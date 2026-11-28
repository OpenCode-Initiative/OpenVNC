# Segurança: controles

| Controle | Requisito |
|---|---|
| Mensagens inválidas | Rejeitar com `Error::Protocol` |
| Payload gigante | Limites configuráveis e obrigatórios |
| Descompressão | Limite de saída |
| Inteiros | `checked_*` em aritmética de tamanho |
| TLS | Validar cadeia e identidade; TOFU explícito |
| Autenticação | Nunca registrar senhas |
| Reconexão | Limite de tentativas e backoff |
| Dependências | `cargo audit`, `cargo deny` |
| Downgrade | Com TLS pedido (`--tls/--pin/--tofu/--ca`), o cliente recusa servidores sem VeNCrypt; `require_tls` no servidor oferece só VeNCrypt |
| Pinning/TOFU | `--pin` fixa o SHA-256 do certificado; `--tofu-accept` grava no known_hosts e depois exige o mesmo certificado |
| Pareamento | Token de 256 bits mostrado uma vez; o servidor guarda só o SHA-256; só trafega dentro do TLS (X509Plain) |
| Revogação | `pair revoke <id>` vale para a próxima conexão |
| Auditoria | JSON lines em `<state_dir>/audit.log`: conexão, TLS, auth (com motivo da falha), recusa, desconexão; nunca tokens nem senhas |
| Força bruta | 5 falhas seguidas por IP bloqueiam por 30 s, dobrando até 15 min; recusa já no aceite (`rejected`/`lockout`); sucesso zera; tabela limitada a 10 mil IPs |
| Restrição de rede | `allowed_networks` (CIDR, IPv4/IPv6) ou `lan_only`; checado antes de qualquer byte de protocolo |
| Autenticação externa | `auth_command` (LDAP/AD, RADIUS, PAM, ponte SSO): senha só pelo stdin, tempo limite, falha fechada, exige `require_tls` |
| Aprovação local | `ask_before_accept` pede confirmação de quem está na máquina |
| Transferência de arquivos | `files_send`/`files_receive` desligáveis, limite `files_max_mb`, diretório fixo, auditada |
| Explorador de arquivos | Caminhos absolutos, sem `..`, NUL, controle, UNC ou prefixo de dispositivo; canonicalizados e confinados a `files_root` (quando definido); links simbólicos nunca seguidos na escrita e na exclusão; listar e baixar exigem `files_send`, criar, renomear, enviar e apagar exigem `files_receive`; cada operação auditada (`fs_list`, `fs_download`, `fs_upload`, `fs_mkdir`, `fs_rename`, `fs_delete`) |
| Bloqueio de entrada local | Só com permissão de controle (sessão sem `view_only`); ganchos de baixo nível que descartam só eventos físicos; liberado ao fim da sessão, na queda da conexão, após 10 s sem tráfego e por guarda `Drop`; auditado (`input_lock`/`input_unlock`) |
| Segredos em repouso | senha local guardada como hash (`password_hash`) ou protegida por DPAPI no Windows (`password_protected`); tokens de pareamento só como SHA-256 |
| Servidor central e AD | Login no AD só por LDAPS com certificado verificado (CA interna configurável); senha vazia recusada antes do bind; filtros e DNs escapados (RFC 4515 e 4514); grupos aninhados (`1.2.840.113556.1.4.1941`); conta desabilitada, bloqueada, expirada ou com troca de senha obrigatória recusada; status e grupos revalidados a cada ticket (cache curto); AD fora do ar responde 503 (falha fechada); `allowed_networks` no central recusa antes do TLS |
| Kerberos | `POST /api/login/negotiate` só aceita Kerberos (NTLM e trocas em várias etapas recusados), cabeçalho até 64 KiB, nome do usuário tirado do contexto de segurança; cliente só envia token por `https://`, exige autenticação mútua e não delega a credencial |
| Só o central | `require_central` no host: só ticket do central (senha local, pareamento, `auth_command` e OIDC direto recusados); RFB sem ticket é fechado e auditado |
| Serviço do Windows | Serviço como LocalSystem; o auxiliar de captura e entrada roda como SYSTEM na sessão do console sem nenhuma janela; a bandeja roda com o token do usuário logado e fala com o auxiliar por pipe local com DACL restrita; sem bandeja, `ask_before_accept` nega |

## Acessos: quem pode entrar e como

1. **Rede:** o IP passa por `allowed_networks`/`lan_only` e pelo bloqueio de força bruta.
2. **Limite:** no máximo `max_clients` sessões simultâneas.
3. **TLS:** com `require_tls`, só VeNCrypt (RFB) ou TLS/QUIC (nativo); sem downgrade.
4. **Credencial** (uma das):
   - senha local do servidor (usuário `openvnc`);
   - token de dispositivo pareado (`pair add`, revogável com `pair revoke`);
   - usuário e senha da empresa via `auth_command`;
   - SSO OIDC (`id_token` por código de dispositivo, só no protocolo nativo, exige TLS);
   - ticket do servidor central (ES256, 120 s, amarrado à máquina, com `jti`), obtido com usuário e senha do AD ou com a conta da sessão (Kerberos). Com `require_central`, só esta.
5. **Aprovação:** `ask_before_accept` (quando ativo).
6. **Permissões da sessão:** `view_only`, `files_send`, `files_receive`.

Sem nenhuma credencial configurada o servidor só aceita escutar em loopback (`allow_no_auth`).

## Explorador de arquivos

No cliente desktop, o botão **Explorador** abre dois painéis: este computador à esquerda e o computador remoto à direita. Cada painel tem barra de caminho, subir um nível, atualizar, lista de unidades e ordenação por nome, tamanho ou data. Arraste itens de um painel para o outro, ou use **Enviar**/**Baixar**; pastas vão inteiras (recursivo). A fila mostra progresso e permite cancelar; o arquivo parcial é apagado. Se o destino já existir, o cliente pede confirmação antes de substituir. **Nova pasta**, **Renomear** e **Apagar** (com confirmação) funcionam nos dois lados. No celular aparece um painel por vez, com seletor "Este aparelho"/"Remoto".

No servidor:

- `files_send = false` desliga listar e baixar; `files_receive = false` desliga criar, renomear, enviar e apagar. Sem nenhum dos dois o recurso nem é oferecido.
- `files_root = "C:\Compartilhado"` restringe o explorador a uma pasta. Se a pasta não existir, o explorador fica desligado (falha fechada). Sem `files_root`, a raiz é a pasta do usuário (perfil), nunca o disco todo.
- Todo caminho é resolvido (`canonicalize`) e recusado se cair fora da raiz; junções e links simbólicos que levam para fora também são recusados.
- **Serviço do Windows:** o auxiliar roda como SYSTEM, mas o explorador e o recebimento de arquivos **nunca acessam o disco como SYSTEM**. Cada operação personifica o usuário logado no console (token de `WTSQueryUserToken`, só na thread da operação, `RevertToSelf` garantido; se ele falhar, o auxiliar encerra). Valem as permissões NTFS desse usuário, arquivos criados ficam com ele como dono, a raiz padrão é o perfil dele e a pasta de recebimento padrão é `<perfil>\Downloads\OpenVNC`. Sem usuário logado (tela de login) as operações de arquivo são recusadas; se outro usuário fizer logon durante a conexão, também (é preciso reconectar).
- `files_max_mb` também limita cada arquivo enviado.
- A raiz nunca pode ser apagada; uma pasta não pode ser movida para dentro dela mesma.

## Bloquear mouse e teclado do computador remoto

A opção **Bloquear mouse e teclado do computador remoto** (barra do cliente, ou menu "..." no celular) impede que alguém na máquina remota use o mouse e o teclado físicos enquanto você controla. A máquina remota mostra um aviso no topo da tela.

- Exige permissão de controle; sessões `view_only` recebem recusa.
- Windows: ganchos `WH_KEYBOARD_LL`/`WH_MOUSE_LL` que descartam eventos não injetados. Não usa `BlockInput`.
- **Ctrl+Alt+Del sempre funciona** (o Windows não deixa bloquear essa sequência), então quem está na máquina sempre consegue recuperá-la.
- Liberação automática: ao desmarcar, ao encerrar a sessão, na queda da conexão, após 10 s sem tráfego do cliente (o cliente envia um ping a cada 3 s enquanto bloqueado) e quando o processo do servidor termina.
- Precisa de um processo na sessão do usuário: a bandeja (`--tray`) ou, no serviço do Windows, o auxiliar que o serviço lança na sessão do console. Um processo preso na sessão 0 não alcança a área de trabalho do usuário.
- Linux e macOS: responde "não suportado".

## Eventos de auditoria

Lista completa e integração com SIEM em [enterprise.md](enterprise.md#5-log-de-auditoria).

## Limitações conhecidas

- VNC Auth (DES) considera só os 8 primeiros caracteres da senha, usa chave de 56 bits e não cifra o tráfego. Mantenha desligada (é o padrão onde há opção de configuração) e use `password_hash` ou `auth_command`; ligue só para clientes VNC legados, em rede confiável.
- SSO OIDC só no protocolo nativo; sem SAML direto; ver as pontes em [enterprise.md](enterprise.md#sso-oidc-saml-entra-id-okta-keycloak). Kerberos só pelo servidor central ([central.md](central.md#active-directory-e-kerberos)).
- No serviço do Windows a pasta de recebimento padrão é `<perfil>\Downloads\OpenVNC`; um redirecionamento da pasta Downloads (pasta conhecida movida por GPO) não é seguido. Defina `files_dir` se precisar de outro lugar.
- `require_central` fecha toda conexão RFB (o RFB não carrega ticket): use o cliente OpenVNC no protocolo nativo.
- Um administrador local (ou qualquer processo com `SeDebugPrivilege`) consegue abrir a bandeja e o auxiliar apesar das DACLs; isso não é uma fronteira contra o administrador da máquina.

## SSO OIDC: reuso de token entre hosts

- **Modo servidor central** (`machine` definido): o ticket traz `openvnc_machine` e `jti`; o host recusa ticket de outra máquina, ticket sem `jti` e reuso do mesmo `iss` + `jti` dentro da validade.
- **Modo SSO genérico** (IdP como Entra ID, Okta, Keycloak, sem `machine`): o ID token só é amarrado à audiência (`aud`, o client id). **Todo host que aceita a mesma audiência aceita o mesmo token.** Um host comprometido (ou um operador mal-intencionado em um deles) que receba o token pode reapresentá-lo em outro host dentro da validade. O cache de reuso é por host e não impede isso.
- Mitigação: defina `OPENVNC_OIDC_HOST_ID=<id do host>` no ambiente do servidor (ou `Verifier::require_host_binding` no código). O token passa a precisar de `openvnc_machine` igual ao id ou de `aud` contendo `<id>` ou `<client_id>:<id>`; configure o IdP para emitir esse claim/audiência por máquina. Sem isso o servidor registra um aviso na inicialização e mantém o comportamento antigo (compatibilidade).
- Alternativa: um client id (audiência) diferente por host ou por grupo de hosts de mesmo nível de confiança, e validade curta do token.
- O cache de reuso usa `iss` + `jti` quando há `jti`; sem `jti`, o hash de `cabeçalho.payload` (a assinatura fica de fora porque ES256 é maleável: `(r, s)` e `(r, n - s)` são ambas válidas).
- O cache de reuso é **persistido** em `<state_dir>\oidc-replay` (uma linha `<chave> <exp>` por token, gravada com `sync_data` antes de aceitar). Ao abrir, entradas vencidas são descartadas e o arquivo é compactado (gravação em `.tmp` e troca atômica); também é compactado quando as linhas passam do dobro das entradas vivas. Reiniciar o host não permite reuso de um ticket ainda válido. Se o arquivo existir e não puder ser lido, ou se a gravação falhar, o token é recusado (falha fechada). Limite de 100 000 entradas vivas.

## Riscos do serviço do Windows e da integração com o AD

| Risco | Situação |
|---|---|
| Explorador e transferência como SYSTEM alcançando todo o disco | Resolvido: personificação do usuário logado por operação, raiz no perfil, recusa sem usuário (veja [Explorador de arquivos](#explorador-de-arquivos)) |
| Kerberos: `spn` ignorado, UPN diferente do `sAMAccountName`, usuário local vencendo o AD | Resolvido no central (veja [central.md](central.md#active-directory-e-kerberos)) |
| `jti` só em memória | Resolvido: cache em disco com validade e limpeza (acima) |
| Falha do `SendSAS` sem aviso | Resolvido: log, aviso ao cliente (mensagem `NOTICE`, capability `0x0060`) e caixa na bandeja |
| `openvnc-config --stop` sem elevação | Resolvido: pede o UAC; recusado, mostra erro claro |
| Outro processo do usuário se passando pela bandeja | Mitigado: conferência de executável e processo pai, DACL da bandeja (veja [enterprise.md](enterprise.md#7-serviço-do-windows)) |
| Logoff e logon reaproveitando o número da sessão | Resolvido: bandeja relançada e pipe recriado com a DACL do usuário novo |

Os procedimentos de teste manual (precisam de Windows real, domínio e console) estão em [enterprise.md](enterprise.md#testes-manuais-do-serviço) e [central.md](central.md#testes-manuais-em-dominio-real).

## Testes de segurança

Bateria ao vivo em `tests/security/battery.py` e SSO ponta a ponta (Keycloak no Podman) em `tests/security/sso_e2e.py` (detalhes em [enterprise.md](enterprise.md#7-testes-de-segurança)).

## Implantação local e corporativa

Ver [enterprise.md](enterprise.md): operação sem internet, LDAP/AD, RADIUS, PAM, SSO e lista de verificação de produção.

Servidor central on-premises (usuarios, grupos, permissoes por maquina e tickets curtos): ver [central.md](central.md).
