//! Passwords at rest, shared by the saved connections and the directory
//! profiles.
//!
//! - Windows: the user's DPAPI (`password_dpapi`).
//! - Android: AES-GCM with a key that never leaves the Android Keystore
//!   (`password_keystore`).
//! - Other systems: plain `password` in a private (0600) file.
//!
//! On Windows and Android a password that cannot be encrypted is not written at
//! all. Passwords are never logged.

use serde_json::{Map, Value};

/// True where stored passwords are encrypted.
pub const ENCRYPTS: bool = cfg!(any(windows, target_os = "android"));

#[cfg(windows)]
const FIELD: &str = "password_dpapi";
#[cfg(target_os = "android")]
const FIELD: &str = "password_keystore";
#[cfg(not(any(windows, target_os = "android")))]
const FIELD: &str = "password";

/// Adds `pw` to a JSON object. Returns false if it could not be encrypted, in
/// which case nothing is added.
pub fn seal_into(o: &mut Map<String, Value>, pw: &str) -> bool {
    let stored = if ENCRYPTS {
        match imp::crypt(pw.as_bytes(), true) {
            Ok(b) => to_hex(&b),
            Err(e) => {
                tracing::warn!("could not encrypt a stored password: {e}");
                return false;
            }
        }
    } else {
        pw.to_owned()
    };
    o.insert(FIELD.into(), Value::String(stored));
    true
}

/// The password stored in a JSON object (empty if absent or unreadable).
pub fn read(o: &Value) -> String {
    let s = |k: &str| o.get(k).and_then(Value::as_str);
    if ENCRYPTS {
        if let Some(h) = s(FIELD) {
            return from_hex(h)
                .and_then(|raw| imp::crypt(&raw, false).ok())
                .and_then(|b| String::from_utf8(b).ok())
                .unwrap_or_default();
        }
    }
    // other systems, or a file written by an older version
    s("password").unwrap_or_default().to_owned()
}

/// True if the object holds a password in plain text where it should be
/// encrypted (older versions on Android).
pub fn is_legacy_plain(o: &Value) -> bool {
    ENCRYPTS && o.get("password").and_then(Value::as_str).is_some()
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn from_hex(hex: &str) -> Option<Vec<u8>> {
    let hex = hex.trim();
    if hex.len() % 2 != 0 {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok())
        .collect()
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    /// Current user's DPAPI (only that user, on this machine, can open it).
    pub fn crypt(data: &[u8], enc: bool) -> std::io::Result<Vec<u8>> {
        let input = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(data.len()).map_err(std::io::Error::other)?,
            pbData: data.as_ptr().cast_mut(),
        };
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        // SAFETY: blobs are valid during the call; the output is freed
        // with LocalFree after being copied
        unsafe {
            let ok = if enc {
                CryptProtectData(
                    &input,
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut out,
                )
            } else {
                CryptUnprotectData(
                    &input,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut out,
                )
            };
            if ok == 0 {
                return Err(std::io::Error::last_os_error());
            }
            let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
            LocalFree(out.pbData.cast());
            Ok(v)
        }
    }
}

/// Android Keystore through JNI. The stored blob is `iv length | iv |
/// ciphertext with the GCM tag`.
#[cfg(target_os = "android")]
#[allow(unsafe_code)]
mod imp {
    use jni::errors::Result as JniResult;
    use jni::objects::{JByteArray, JObject, JValue};
    use jni::{JNIEnv, JavaVM};

    const PROVIDER: &str = "AndroidKeyStore";
    const ALIAS: &str = "openvnc.passwords";
    const TRANSFORMATION: &str = "AES/GCM/NoPadding";
    // javax.crypto.Cipher and android.security.keystore.KeyProperties constants
    const ENCRYPT_MODE: i32 = 1;
    const DECRYPT_MODE: i32 = 2;
    const PURPOSE_ENCRYPT_DECRYPT: i32 = 1 | 2;
    const TAG_BITS: i32 = 128;

    pub fn crypt(data: &[u8], enc: bool) -> std::io::Result<Vec<u8>> {
        let ctx = ndk_context::android_context();
        // SAFETY: android-activity fills ndk_context with this process's Java VM
        // before android_main runs, and the VM lives as long as the process
        let vm = unsafe { JavaVM::from_raw(ctx.vm().cast()) }.map_err(std::io::Error::other)?;
        let mut env = vm.attach_current_thread().map_err(std::io::Error::other)?;
        let r = env.with_local_frame(32, |env| {
            if enc {
                encrypt(env, data)
            } else {
                decrypt(env, data)
            }
        });
        if r.is_err() {
            // a pending Java exception would break every later JNI call
            let _ = env.exception_clear();
        }
        r.map_err(std::io::Error::other)
    }

    /// The app's AES key, created on first use.
    fn key<'a>(env: &mut JNIEnv<'a>) -> JniResult<JObject<'a>> {
        let provider = env.new_string(PROVIDER)?;
        let alias = env.new_string(ALIAS)?;
        let store = env
            .call_static_method(
                "java/security/KeyStore",
                "getInstance",
                "(Ljava/lang/String;)Ljava/security/KeyStore;",
                &[JValue::Object(&provider)],
            )?
            .l()?;
        env.call_method(
            &store,
            "load",
            "(Ljava/security/KeyStore$LoadStoreParameter;)V",
            &[JValue::Object(&JObject::null())],
        )?;
        let key = env
            .call_method(
                &store,
                "getKey",
                "(Ljava/lang/String;[C)Ljava/security/Key;",
                &[JValue::Object(&alias), JValue::Object(&JObject::null())],
            )?
            .l()?;
        if !key.as_raw().is_null() {
            return Ok(key);
        }

        let aes = env.new_string("AES")?;
        let generator = env
            .call_static_method(
                "javax/crypto/KeyGenerator",
                "getInstance",
                "(Ljava/lang/String;Ljava/lang/String;)Ljavax/crypto/KeyGenerator;",
                &[JValue::Object(&aes), JValue::Object(&provider)],
            )?
            .l()?;
        let builder = env.new_object(
            "android/security/keystore/KeyGenParameterSpec$Builder",
            "(Ljava/lang/String;I)V",
            &[JValue::Object(&alias), JValue::Int(PURPOSE_ENCRYPT_DECRYPT)],
        )?;
        for (setter, value) in [
            ("setBlockModes", "GCM"),
            ("setEncryptionPaddings", "NoPadding"),
        ] {
            let value = env.new_string(value)?;
            let values = env.new_object_array(1, "java/lang/String", &value)?;
            env.call_method(
                &builder,
                setter,
                "([Ljava/lang/String;)Landroid/security/keystore/KeyGenParameterSpec$Builder;",
                &[JValue::Object(&values)],
            )?;
        }
        let spec = env
            .call_method(
                &builder,
                "build",
                "()Landroid/security/keystore/KeyGenParameterSpec;",
                &[],
            )?
            .l()?;
        env.call_method(
            &generator,
            "init",
            "(Ljava/security/spec/AlgorithmParameterSpec;)V",
            &[JValue::Object(&spec)],
        )?;
        env.call_method(&generator, "generateKey", "()Ljavax/crypto/SecretKey;", &[])?
            .l()
    }

    fn cipher<'a>(env: &mut JNIEnv<'a>) -> JniResult<JObject<'a>> {
        let name = env.new_string(TRANSFORMATION)?;
        env.call_static_method(
            "javax/crypto/Cipher",
            "getInstance",
            "(Ljava/lang/String;)Ljavax/crypto/Cipher;",
            &[JValue::Object(&name)],
        )?
        .l()
    }

    fn do_final(env: &mut JNIEnv<'_>, cipher: &JObject<'_>, data: &[u8]) -> JniResult<Vec<u8>> {
        let input = env.byte_array_from_slice(data)?;
        let out = env
            .call_method(cipher, "doFinal", "([B)[B", &[JValue::Object(&input)])?
            .l()?;
        env.convert_byte_array(&JByteArray::from(out))
    }

    fn encrypt(env: &mut JNIEnv<'_>, data: &[u8]) -> JniResult<Vec<u8>> {
        let key = key(env)?;
        let cipher = cipher(env)?;
        // the Keystore picks a fresh random IV for every encryption
        env.call_method(
            &cipher,
            "init",
            "(ILjava/security/Key;)V",
            &[JValue::Int(ENCRYPT_MODE), JValue::Object(&key)],
        )?;
        let sealed = do_final(env, &cipher, data)?;
        let iv = env.call_method(&cipher, "getIV", "()[B", &[])?.l()?;
        let iv = env.convert_byte_array(&JByteArray::from(iv))?;
        let len = u8::try_from(iv.len()).map_err(|_| jni::errors::Error::JavaException)?;
        let mut out = vec![len];
        out.extend_from_slice(&iv);
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    fn decrypt(env: &mut JNIEnv<'_>, data: &[u8]) -> JniResult<Vec<u8>> {
        let bad = || jni::errors::Error::NullPtr("malformed stored password");
        let (&len, rest) = data.split_first().ok_or_else(bad)?;
        let len = usize::from(len);
        if rest.len() <= len {
            return Err(bad());
        }
        let (iv, sealed) = rest.split_at(len);
        let key = key(env)?;
        let cipher = cipher(env)?;
        let iv = env.byte_array_from_slice(iv)?;
        let spec = env.new_object(
            "javax/crypto/spec/GCMParameterSpec",
            "(I[B)V",
            &[JValue::Int(TAG_BITS), JValue::Object(&iv)],
        )?;
        env.call_method(
            &cipher,
            "init",
            "(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V",
            &[
                JValue::Int(DECRYPT_MODE),
                JValue::Object(&key),
                JValue::Object(&spec),
            ],
        )?;
        do_final(env, &cipher, sealed)
    }
}

#[cfg(not(any(windows, target_os = "android")))]
mod imp {
    pub fn crypt(_: &[u8], _: bool) -> std::io::Result<Vec<u8>> {
        Err(std::io::Error::other(
            "no password encryption on this system",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_password_roundtrip() {
        let mut o = Map::new();
        assert!(seal_into(&mut o, "s3cret pässword"));
        let v = Value::Object(o);
        assert_eq!(read(&v), "s3cret pässword");
        assert!(!is_legacy_plain(&v));
    }

    #[test]
    fn hex_roundtrip_and_bad_input() {
        assert_eq!(from_hex(&to_hex(&[0, 1, 255])), Some(vec![0, 1, 255]));
        assert_eq!(from_hex("abc"), None);
        assert_eq!(from_hex("zz"), None);
    }
}
