# Servidor central OpenVNC (on-premises)

`openvnc-central` e um servidor da propria empresa que concentra usuarios,
grupos, maquinas e permissoes. Ele nao depende de internet nem de nuvem:
roda numa maquina da rede interna, so fala HTTPS e tem a propria CA.

Fluxo:

1. O usuario entra no central (usuario e senha, ou codigo de dispositivo).
2. O central lista as maquinas liberadas para ele, com as permissoes.
3. Ao escolher uma maquina, o cliente pede um **ticket**: um JWT ES256 de
   vida curta (padrao 120 s) com `iss`, `aud=openvnc`, `sub`,
   `preferred_username`, `groups`, `openvnc_machine`, `openvnc_perms`,
   `exp` e `jti`.
4. O cliente conecta no protocolo nativo e envia o ticket como token OIDC.
5. O servidor da maquina confere a assinatura pelo `/jwks` do central,
   confere que `openvnc_machine` e ele mesmo e aplica as permissoes.

## Instalacao

```toml
# central.toml
listen = "0.0.0.0:8443"
issuer = "https://central.empresa.local:8443"   # URL que clientes e servidores usam
state_dir = "central-state"                      # CA, chave ES256 e store.json
# tls_names = ["central.empresa.local", "10.0.0.2"]  # vazio = host do issuer
# client_id = "openvnc"      # aud dos tickets
# ticket_ttl = 120           # segundos
# session_ttl = 900          # sessao de login, segundos
# audit_log = "audit.log"    # vazio = state_dir/audit.log
# lockout_free = 5           # falhas livres antes do bloqueio progressivo
# max_connections = 256
```

```sh
openvnc-central -c central.toml init                 # CA, chaves e banco vazio
openvnc-central -c central.toml export-ca --out ca.pem
openvnc-central -c central.toml serve
```

Distribua `ca.pem` para clientes e servidores (ou instale no sistema).
Tambem fica disponivel em `GET /ca.pem`, mas so confie nela por um canal
seguro.

## Administracao (CLI)

As senhas vem da variavel `OPENVNC_CENTRAL_PASSWORD` ou de um prompt, nunca
da linha de comando. Senhas sao guardadas com Argon2id.

```sh
openvnc-central -c central.toml group add suporte
openvnc-central -c central.toml user add alice --group suporte
openvnc-central -c central.toml user add root --admin
openvnc-central -c central.toml user passwd|disable|enable|del alice
openvnc-central -c central.toml machine add pc-01 --name "Financeiro" \
    --address 10.0.0.5 --port 5901 --fingerprint AA:BB:...
#   imprime o segredo da maquina (ultima linha): guarde, nao aparece de novo
openvnc-central -c central.toml machine reset-secret pc-01
openvnc-central -c central.toml grant --group suporte --machine pc-01 --perms view,control,files
openvnc-central -c central.toml grant --user carol --machine pc-01 --perms view --ask true
openvnc-central -c central.toml revoke --user carol --machine pc-01
openvnc-central -c central.toml grants
openvnc-central -c central.toml audit --limit 100
```

Permissoes: `view` (obrigatoria para abrir a sessao), `control` (teclado e
mouse), `files` (transferencia de arquivos), `clipboard` (reservada).
`--ask true|false` sobrepoe a aprovacao local de quem esta na maquina.
A `--fingerprint` e a saida de `openvnc-server -c s.toml fingerprint`; o
cliente fixa o TLS por ela.

## Configuracao do servidor da maquina

```toml
oidc_issuer = "https://central.empresa.local:8443"
oidc_client_id = "openvnc"
oidc_ca = "ca.pem"
central_machine_id = "pc-01"      # recusa tickets de outras maquinas e aplica perms
central_url = "https://central.empresa.local:8443"   # opcional: envia auditoria
central_secret_env = "OPENVNC_CENTRAL_SECRET"         # ou central_secret = "..."
```

Com `central_machine_id`, um ticket sem `openvnc_perms` e recusado. Sem
`control`, a entrada e ignorada (evento `input_denied`, uma vez por
sessao); sem `files`, a transferencia e recusada. O evento `session_perms`
registra as permissoes de cada sessao. Com `central_url`, os eventos de
auditoria sao enviados em lotes para `POST /api/audit` (melhor esforco; o
segredo nunca vai para o log).

## Clientes

Desktop: marque **Servidor central da empresa**, informe URL e CA
(opcional). Numa maquina do dominio com o `[kerberos]` ligado no central, o
cliente mostra "Conectado como EMPRESA\fulano" e **Entrar** usa a conta da
sessao (SSPI no Windows, cache Kerberos via GSSAPI no Linux), sem pedir
senha. **Usar outra conta** volta para usuario e senha. Depois clique em
uma maquina da lista.

CLI:

```sh
# conta da sessao (Kerberos), sem senha
openvnc central-login https://central:8443 --ca ca.pem
# usuario e senha
OPENVNC_CENTRAL_PASSWORD=... openvnc central-login https://central:8443 --user alice --ca ca.pem
openvnc native pc-01 --central https://central:8443 --central-ca ca.pem --user alice -o tela.png
```

Sem `--user`, a CLI tenta o Kerberos com a conta da sessao; `--no-kerberos`
desliga essa tentativa. Com `--user` e sem a variavel, a senha e pedida no
terminal (`--password-stdin` le uma linha da entrada padrao).

Kerberos no cliente: so por `https://`, sempre com autenticacao mutua (o
login falha se a resposta do central nao provar a identidade do servico),
sem NTLM e sem delegar a credencial. No Linux, sem ticket valido
(`klist` vazio), rode `kinit` ou faca login no dominio; a biblioteca
`libgssapi_krb5.so.2` (pacote `libgssapi-krb5-2` ou `krb5-libs`) precisa
estar instalada. O celular nao tem conta de dominio: continua com usuario
e senha.

## API

| Metodo | Caminho | Uso |
|---|---|---|
| GET | `/.well-known/openid-configuration`, `/jwks` | descoberta OIDC e chave ES256 |
| GET | `/ca.pem`, `/health` | CA e saude |
| POST | `/api/login` | `{"user","password"}` devolve `session` |
| POST | `/api/login/negotiate` | Kerberos, `Authorization: Negotiate` (ver abaixo) |
| GET | `/api/machines` | catalogo (Bearer sessao) |
| POST | `/api/ticket` | `{"machine"}` devolve `ticket` (403 sem concessao) |
| POST | `/api/audit` | ndjson, `Authorization: Machine <id> <segredo>` |
| GET | `/api/audit?limit=N` | auditoria, so administradores |
| POST | `/oauth/device`, `/oauth/token`; GET/POST `/device` | fluxo por codigo de dispositivo |

Falhas de login seguidas geram bloqueio progressivo em tres chaves:

- usuario + IP: apos `lockout_free` falhas, 30 s dobrando ate 15 min;
- so IP (mais forte contra varredura de varios usuarios): apos 3x `lockout_free` falhas, ate 15 min; um login correto nao zera;
- so usuario (global): apos 4x `lockout_free` falhas, no maximo 60 s, para que ninguem consiga travar a conta de outra pessoa por muito tempo.

Na pagina `/device` o usuario primeiro informa o codigo; so entao ve a
maquina alvo e o `client_id` do pedido e precisa marcar a confirmacao
antes de aprovar. Nunca aprove um codigo que voce nao iniciou.

## Active Directory e Kerberos

### Rede permitida

```toml
allowed_networks = ["10.0.0.0/8", "192.168.10.0/24", "fd00::/8"]
```

Conexões de IPs fora das faixas são fechadas logo no `accept`, antes do
handshake TLS. Cada recusa gera o evento `central_net_denied` na
auditoria, com limite de frequência (os excedentes são contados em
`suppressed`). Lista vazia aceita qualquer rede.

### `[ldap]`: login com usuário e senha do AD

```toml
# local_users = true   # padrão: false quando há [ldap] (ligue só para uma conta de emergência)

[ldap]
url = "ldaps://dc01.empresa.local:636"     # só ldaps:// (ldap:// e StartTLS são recusados)
domain = "empresa.local"
netbios = "EMPRESA"
base_dn = "DC=empresa,DC=local"
ca_file = "ca-interna.pem"                  # opcional; sem ele, raízes do sistema
bind_dn = "svc-openvnc@empresa.local"       # conta de serviço, só leitura
bind_password_env = "OPENVNC_LDAP_PASSWORD" # a senha fica na variável, nunca no arquivo
group_cache_ttl = 300                       # segundos; 0 = consulta o AD sempre
timeout = 5                                 # segundos por operação (1 a 20)

[[ldap.group_map]]
ad_group = "CN=Suporte N1,OU=Grupos,DC=empresa,DC=local"
group = "suporte"

[[ldap.group_map]]
ad_group = "CN=Admins OpenVNC,OU=Grupos,DC=empresa,DC=local"
group = "admins"
admin = true
```

- O usuário pode digitar `maria`, `maria@empresa.local` ou `EMPRESA\maria`.
  A identidade canônica é `maria@empresa.local` (minúsculas) e o nome
  exibido é `EMPRESA\maria`.
- A senha é conferida por bind da própria conta. Senha vazia é recusada
  antes de qualquer conexão (no AD ela viraria bind anônimo).
- Status e grupos são lidos pela conta de serviço, com grupos aninhados
  (`memberOf:1.2.840.113556.1.4.1941:`). Os DNs do `group_map` são
  comparados sem diferença de maiúsculas. Quem não cai em nenhum grupo
  mapeado é recusado (`sem_grupo`).
- Contas desabilitadas, bloqueadas, expiradas ou com troca de senha
  obrigatória são recusadas (`desabilitada`, `bloqueada`, `expirada`,
  `senha_expirada`).
- A cada sessão usada e a cada ticket emitido a conta é revalidada (com o
  cache de `group_cache_ttl`). Se o AD estiver fora do ar, o acesso é
  negado (HTTP 503) e a auditoria registra `ad_indisponivel`.
- Concessões aceitam `group:<grupo do central>` e também
  `user:maria@empresa.local`.
- Os bloqueios progressivos valem também para o AD (chave pela identidade
  canônica).
- A auditoria de login registra `user`, `display`, `ip`, `via`
  (`local`, `ldap` ou `kerberos`), `flow` (`api` ou `device`), `result` e
  `reason`. A senha nunca é registrada.

Conta de serviço: crie um usuário comum (por exemplo `svc-openvnc`), sem
privilégios além de leitura do diretório, senha longa e sem expiração
interativa. Não use uma conta administrativa.

### `[kerberos]`: login sem senha (`POST /api/login/negotiate`)

```toml
[kerberos]
enabled = true
realm = "EMPRESA.LOCAL"
spn = "HTTP/central.empresa.local"
keytab = "/etc/openvnc/central.keytab"  # só Linux; no Windows vale a conta do serviço
```

Exige `[ldap]` (status e grupos vêm do AD). O cliente envia
`Authorization: Negotiate <token>` com corpo vazio ou `{}`. Respostas:

- 200 com o mesmo JSON de `/api/login` mais `display`, e
  `WWW-Authenticate: Negotiate <token>` quando há autenticação mútua;
- 401 com `WWW-Authenticate: Negotiate` e `{"error"}` em falha; NTLM ou
  troca em várias etapas recebe "apenas Kerberos e aceito";
- 404 quando o Kerberos não está ligado.

Registre o SPN na conta de serviço que roda o central:

```bat
setspn -S HTTP/central.empresa.local EMPRESA\svc-openvnc
```

No Linux, gere a keytab no AD com `ktpass` (ou no próprio Linux com
`msktutil`) e restrinja a permissão:

```sh
ktpass -princ HTTP/central.empresa.local@EMPRESA.LOCAL -mapuser EMPRESA\svc-openvnc \
  -crypto AES256-SHA1 -ptype KRB5_NT_PRINCIPAL -pass * -out central.keytab
# ou: msktutil --create --service HTTP/central.empresa.local --keytab /etc/openvnc/central.keytab --enctypes 0x18
chown openvnc:openvnc /etc/openvnc/central.keytab && chmod 600 /etc/openvnc/central.keytab
```

Cuidados:

- **Relógio**: o Kerberos recusa tickets com diferença maior que 5 minutos.
  Sincronize o central com o NTP do domínio.
- **Criptografia**: habilite só AES (marque "Esta conta oferece suporte a
  criptografia AES 256" na conta de serviço) e desative RC4 por GPO.
- **Replay**: a biblioteca Kerberos (SSPI ou MIT krb5) mantém o cache de
  replay; além disso o token só vale dentro de TLS.
- O cabeçalho aceita token de até 64 KiB em base64 válido.

## Limitacoes

- Sem pagina web de administracao (so a CLI).
- O servidor da maquina guarda os `jti` usados so em memoria: apos
  reiniciar, um ticket ainda valido poderia ser reaproveitado. Mantenha
  `ticket_ttl` baixo.
- `clipboard` ainda nao e aplicada (nao ha canal de area de transferencia).
- Sessoes de login ficam em memoria: reiniciar o central encerra todas.

## Teste ponta a ponta

```sh
python -I tests/security/central_e2e.py <dir com openvnc-central, openvnc-server e openvnc>
```
