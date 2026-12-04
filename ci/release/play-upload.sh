#!/usr/bin/env bash
# Publishes an .aab to Google Play (Android Publisher API v3).
# Usage: play-upload.sh AAB VERSION [TRACK]   (TRACK default: production)
#
# PLAY_SERVICE_ACCOUNT_JSON holds the JSON key of a Google Cloud service
# account that was invited in the Play Console (Users and permissions) with
# release rights for the app. The release goes to Google review; with managed
# publishing off it goes live as soon as it is approved, in every country of
# the track. Release notes come from packaging/android/play/release-notes/ and
# the store listing from packaging/android/play/listing/<language>/.
set -euo pipefail
AAB="$1"; VER="$2"; TRACK="${3:-production}"
PKG="org.opencode.openvnc"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
API="https://androidpublisher.googleapis.com/androidpublisher/v3/applications/$PKG"
UP="https://androidpublisher.googleapis.com/upload/androidpublisher/v3/applications/$PKG"
[ -f "$AAB" ] || { echo "bundle not found: $AAB" >&2; exit 1; }
[ -n "${PLAY_SERVICE_ACCOUNT_JSON:-}" ] || { echo "PLAY_SERVICE_ACCOUNT_JSON is not set" >&2; exit 1; }

T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
printf '%s' "$PLAY_SERVICE_ACCOUNT_JSON" > "$T/sa.json"
jq -r .private_key "$T/sa.json" > "$T/key.pem"
EMAIL="$(jq -r .client_email "$T/sa.json")"
AUD="$(jq -r '.token_uri // "https://oauth2.googleapis.com/token"' "$T/sa.json")"

b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
NOW="$(date +%s)"
HEAD="$(printf '{"alg":"RS256","typ":"JWT"}' | b64url)"
CLAIM="$(jq -cn --arg iss "$EMAIL" --arg aud "$AUD" --argjson iat "$NOW" \
  '{iss:$iss, scope:"https://www.googleapis.com/auth/androidpublisher", aud:$aud, iat:$iat, exp:($iat+3600)}' | b64url)"
SIG="$(printf '%s.%s' "$HEAD" "$CLAIM" | openssl dgst -sha256 -sign "$T/key.pem" -binary | b64url)"
TOKEN="$(curl -sS --fail-with-body "$AUD" \
  --data-urlencode 'grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer' \
  --data-urlencode "assertion=$HEAD.$CLAIM.$SIG" | jq -r .access_token)"
[ -n "$TOKEN" ] && [ "$TOKEN" != null ] || { echo "no access token" >&2; exit 1; }
AUTH=(-H "Authorization: Bearer $TOKEN")

EDIT="$(curl -sS --fail-with-body "${AUTH[@]}" -X POST "$API/edits" | jq -r .id)"
echo "edit $EDIT"
VC="$(curl -sS --fail-with-body "${AUTH[@]}" -X POST \
  -H 'Content-Type: application/octet-stream' --data-binary @"$AAB" \
  "$UP/edits/$EDIT/bundles?uploadType=media" | jq -r .versionCode)"
echo "uploaded versionCode $VC"

NOTES='[]'
for f in "$ROOT"/packaging/android/play/release-notes/*.txt; do
  [ -f "$f" ] || continue
  NOTES="$(jq -c --arg l "$(basename "$f" .txt)" --rawfile t "$f" \
    '. + [{language:$l, text:($t | rtrimstr("\n"))}]' <<< "$NOTES")"
done
BODY="$(jq -cn --arg tr "$TRACK" --arg n "$VER" --arg vc "$VC" --argjson notes "$NOTES" \
  '{track:$tr, releases:[{name:$n, versionCodes:[$vc], status:"completed", releaseNotes:$notes}]}')"
curl -sS --fail-with-body "${AUTH[@]}" -X PUT -H 'Content-Type: application/json' \
  --data "$BODY" "$API/edits/$EDIT/tracks/$TRACK" >/dev/null

# store listing (title, short and full description) per language
for d in "$ROOT"/packaging/android/play/listing/*/; do
  L="$(basename "$d")"
  LBODY="$(jq -cn --arg l "$L" --rawfile ti "$d/title.txt" --rawfile sh "$d/short.txt" --rawfile fu "$d/full.txt" \
    '{language:$l, title:($ti|rtrimstr("\n")), shortDescription:($sh|rtrimstr("\n")), fullDescription:($fu|rtrimstr("\n"))}')"
  curl -sS --fail-with-body "${AUTH[@]}" -X PUT -H 'Content-Type: application/json' \
    --data "$LBODY" "$API/edits/$EDIT/listings/$L" >/dev/null
  echo "listing $L updated"
done
curl -sS --fail-with-body "${AUTH[@]}" -X POST "$API/edits/$EDIT:commit" >/dev/null
echo "version $VER ($VC) sent to the $TRACK track"
