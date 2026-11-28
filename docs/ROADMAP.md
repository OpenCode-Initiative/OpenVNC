# Roadmap corporativo do OpenVNC

Objetivo: uma empresa grande instala um servidor central ligado ao Active
Directory. O funcionário abre o cliente na própria máquina (Windows, Linux ou
macOS já logada no domínio) e conecta **com a conta da sessão ativa**, sem
digitar senha. Só entra quem tem o grupo certo no AD, só para as máquinas
liberadas, só por dentro da VPN, com tudo auditado.

Situação em 2026-11-28 (v0.8.1 publicada, `main` em `d41eefe`).

## Onde estamos

| Peça | Hoje | Falta para o cenário corporativo |
|---|---|---|
| Servidor central | Usuários e grupos **locais** com hash de senha, permissões por máquina, ticket ES256 de 120 s, bloqueio por força bruta, auditoria, CLI de administração | Login pelo AD, grupos do AD, Kerberos (sessão do Windows), filtro de rede, painel web, alta disponibilidade, pacote de instalação |
| Servidor da máquina (host) | TLS, `allowed_networks`, `auth_command` (script LDAP/AD/RADIUS/PAM), OIDC, aceita ticket do central, aprovação de quem está na máquina, auditoria | Obrigar o central (`require_central`), rodar como serviço do sistema (tela de login e UAC), cadastro automático no central, `jti` persistente |
| Clientes (desktop, CLI, Android) | Senha, pareamento, OIDC, modo central com usuário e senha, catálogo de conexões | Usar a conta logada no sistema (SSPI/GSSAPI), mostrar "conectado como DOMINIO\usuario", políticas por GPO/MDM |
| Distribuição | Instalador Inno Setup (Windows), .deb, tar.gz, DMG, APK sem assinatura de produção | MSI para GPO/Intune, modelos ADMX, assinatura de código, atualização automática, pacote do central |

Legenda de prioridade: **P0** bloqueia o uso corporativo, **P1** necessário
para produção, **P2** desejável, **P3** futuro.

## Fase 0: estabilizar o que existe (agora)

- [ ] **P0** CI toda verde no `main` (correções enviadas em `d41eefe`) e APK gerado pela pipeline.
- [x] **P0** `openvnc-server.exe` sem `-c` fecha sozinho no Windows: achar o caminho padrão da configuração e mostrar o erro.
- [ ] **P0** Confirmar que o servidor sobe sozinho depois de reiniciar o Windows.
- [ ] **P1** Trocar a senha de teste do ambiente de homologação.
- [ ] **P1** Rodar a bateria completa (`tests/security/battery.py`, `central_e2e.py`, `sso_e2e.py`) contra os binários da próxima versão.
- [ ] **P1** Release v0.8.2 com as mudanças pós-v0.8.1 (catálogo, barra de teclas, modo ultra rápido, giro de tela).
- [x] **P2** `clients/android/Cargo.toml` com `[lints] workspace = true` e sem o aviso de `windows_subsystem` no build do Android.

## Fase 1: servidor central integrado ao AD (identidade)

Meta: o central deixa de ter usuários próprios e passa a confiar no AD.

- [x] **P0** Login por LDAPS no AD (bind com a conta do usuário, nunca LDAP sem TLS), CA interna configurável. (código pronto, falta teste manual em domínio real)
- [x] **P0** Leitura dos grupos do usuário, inclusive aninhados (`memberOf` com a regra `1.2.840.113556.1.4.1941`). (código pronto, falta teste manual em domínio real)
- [x] **P0** Mapear grupos do AD para permissões: `grupo AD -> máquinas ou OU -> permissões (ver, controlar, arquivos, clipboard, aprovação)`. (código pronto, falta teste manual em domínio real)
- [x] **P0** Recusar conta desabilitada, bloqueada, expirada ou com senha expirada (`userAccountControl`, `accountExpires`, `pwdLastSet`). (código pronto, falta teste manual em domínio real)
- [x] **P0** `allowed_networks` também no central (só aceita a faixa da VPN e da rede interna).
- [x] **P0** No host: `require_central = true` (recusa senha local, pareamento e OIDC direto; só ticket do central).
- [ ] **P1** Conta de serviço do central só com leitura no AD; segredo fora do arquivo de configuração (cofre do sistema ou variável protegida).
- [x] **P1** Cache curto dos grupos com revalidação no momento do ticket (remoção do grupo vale em minutos, não na próxima sessão).
- [ ] **P1** Lista de máquinas vinda do AD (OU de computadores) em vez de cadastro manual.
- [x] **P1** Usuários locais do central só para emergência ("break glass"), desligados por padrão e auditados.
- [x] **P1** UPN diferente do `sAMAccountName` resolvido pelo LDAP (senha e Kerberos), `spn` conferido no ticket e precedência local x AD configurável (`user_precedence`). (código pronto, falta teste manual em domínio real)
- [ ] **P2** Vários domínios e florestas (relações de confiança) e `DOMINIO\usuario`.

Critério de pronto: um usuário do AD no grupo `VNC-Suporte` acessa só as máquinas
mapeadas; ao sair do grupo ou ter a conta desabilitada, o próximo ticket é negado.

## Fase 2: login único com a conta da sessão ativa (o ponto principal)

Meta: o cliente descobre a conta logada no sistema e prova essa identidade ao
central **sem pedir senha**. O padrão corporativo para isso é Kerberos
(SPNEGO / `Authorization: Negotiate`), o mesmo usado por IIS, SQL Server e
navegadores em intranet.

### Central

- [x] **P0** Endpoint `POST /api/login/negotiate` aceitando SPNEGO/Kerberos. (código pronto, falta teste manual em domínio real)
- [ ] **P0** SPN `HTTP/central.empresa.local` registrado na conta de serviço e keytab protegido no servidor.
- [x] **P0** Validação do ticket Kerberos (no Windows via SSPI; no Linux via GSSAPI/MIT ou Heimdal), proteção contra replay, relógio sincronizado (NTP) documentado. (código pronto; replay barrado pelo próprio Kerberos e NTP documentado em docs/central.md; falta teste manual)
- [x] **P1** Grupos lidos do PAC do ticket ou por LDAP (Fase 1), com a mesma regra de permissões. (feito por LDAP; PAC ainda não)
- [ ] **P1** Exigir Kerberos com AES (recusar RC4) e documentar a política de domínio necessária.

### Cliente Windows

- [x] **P0** Detectar se a máquina está no domínio e qual a conta da sessão (`GetUserNameExW`, `NetGetJoinInformation`).
- [x] **P0** Obter o ticket com SSPI (`AcquireCredentialsHandle` + `InitializeSecurityContext`, pacote Negotiate), sem nunca ver a senha. (código pronto, falta teste manual em domínio real)
- [x] **P0** Tela do cliente: "Conectado como EMPRESA\fulano" e botão "Usar outra conta" (cai para usuário e senha).
- [ ] **P1** Máquinas só no Entra ID (sem AD local): login OIDC silencioso pelo WAM (token da sessão do Windows).

### Cliente Linux

- [x] **P0** Usar o cache Kerberos da sessão (máquina no domínio com SSSD/realmd ou `kinit`), via GSSAPI. (código pronto, não compilado nem testado no Linux)
- [x] **P1** Mensagem clara quando não há ticket ("rode kinit" ou "faça login no domínio").

### Cliente macOS

- [ ] **P1** GSSAPI com o ticket do sistema (Mac ligado ao AD ou com a extensão Kerberos SSO da Apple).
- [ ] **P2** Platform SSO (Entra ID) para Macs sem AD.

### Celular (Android, depois iOS)

- [ ] **P1** O celular não tem conta de domínio: login OIDC (Entra ID, ADFS, Keycloak) com MFA, central troca o token por ticket.
- [ ] **P2** Configuração gerenciada por MDM (endereço do central, CA, bloqueio de senha local).

### Na máquina de destino

- [ ] **P1** Mostrar a quem está na máquina o nome real de quem conecta ("EMPRESA\fulano quer acessar"), vindo do ticket assinado.
- [ ] **P2** Regra opcional: só aceitar se o usuário logado no destino for o dono da máquina ou se ele aprovar.

Critério de pronto: no Windows e no Linux do domínio, o cliente conecta sem
pedir senha, a auditoria registra `EMPRESA\fulano`, e a mesma conta fora do
grupo é recusada.

## Fase 3: host pronto para produção corporativa

- [x] **P0** Servidor do Windows como **serviço do sistema** (hoje é tarefa agendada no logon): funciona antes do login, na tela bloqueada e na troca de usuário. (código pronto, falta teste manual)
- [x] **P0** Captura e entrada na área de trabalho segura (tela de login, UAC, Ctrl+Alt+Del via `SendSAS`), com um processo auxiliar por sessão (`WTSGetActiveConsoleSessionId`, `CreateProcessAsUser`). (código pronto, falta teste manual na tela de login e no UAC)
- [ ] **P0** Cadastro automático do host no central usando a conta de computador do AD ou certificado do AD CS (fim do segredo copiado à mão).
- [x] **P1** `jti` dos tickets guardado em disco (`<state_dir>\oidc-replay`, com validade, limpeza e falha fechada).
- [x] **P0** Explorador e transferência de arquivos do serviço rodando como o usuário logado (personificação por operação, raiz no perfil, recusa sem usuário). (código pronto, falta teste manual)
- [x] **P1** Aviso ao cliente e à bandeja quando o `SendSAS` falha. (código pronto, falta teste manual)
- [x] **P1** `openvnc-config --stop` pede o UAC ou falha com mensagem clara. (código pronto, falta teste manual)
- [x] **P1** Pipe da bandeja: confere executável e processo pai do cliente, DACL da bandeja, recriação do pipe e da bandeja a cada logon e logoff. (código pronto, falta teste manual)
- [ ] **P2** Seguir o redirecionamento da pasta Downloads (pasta conhecida) no recebimento de arquivos do serviço.
- [ ] **P1** Instalador cria regra de firewall liberando a porta só para as redes da VPN.
- [ ] **P1** Certificado do host emitido pela CA interna e renovado automaticamente.
- [ ] **P1** Canal de área de transferência (permissão `clipboard` existe no central mas ainda não é aplicada).
- [ ] **P2** Linux: serviço systemd com acesso à tela de login (GDM/SDDM) e Wayland real (TD-003).
- [ ] **P2** macOS: ScreenCaptureKit e permissões TCC (TD-002), instalação por perfil MDM (PPPC).

## Fase 4: administração e governança

- [ ] **P0** Painel web de administração no central (hoje só CLI), com login pelo AD e papéis (administrador, auditor, operador).
- [ ] **P1** Envio da auditoria para SIEM (syslog/CEF, JSON), com cadeia de hash para detectar adulteração.
- [ ] **P1** Políticas por grupo: horários permitidos, duração máxima da sessão, tempo sem ação, exigir aprovação, proibir arquivos.
- [ ] **P1** MFA adicional para grupos sensíveis (servidores, diretoria) no momento do ticket.
- [ ] **P2** Acesso sob demanda: pedido, aprovação por gestor e liberação temporária.
- [ ] **P2** Encerrar sessões ativas pelo painel e ver quem está conectado onde.
- [ ] **P2** Gravação de sessão opcional, com aviso ao usuário (LGPD).
- [ ] **P2** Relatórios de acesso por usuário, máquina e período.

## Fase 5: operação e escala

- [ ] **P0** Pacote do central: serviço Windows (MSI), .deb/.rpm com systemd e imagem de container.
- [ ] **P1** Armazenamento: trocar `store.json` por SQLite (instância única) e PostgreSQL (vários nós).
- [ ] **P1** Alta disponibilidade: dois ou mais centrais atrás de balanceador, sessões de login compartilhadas (hoje em memória: reiniciar derruba todos).
- [ ] **P1** Backup e restauração documentados, rotação da chave de assinatura dos tickets.
- [ ] **P1** MSI dos clientes e hosts para GPO e Intune, com modelos ADMX/ADML para as configurações.
- [ ] **P1** Assinatura de código: Authenticode no Windows, notarização no macOS, chave de produção no APK.
- [ ] **P2** Atualização automática com pacotes assinados e canal controlado pela empresa.
- [ ] **P2** Métricas (Prometheus) e verificação de saúde do central e dos hosts.

## Fase 6: cobertura de plataformas e recursos

- [ ] **P1** Áudio remoto (item pendente do pedido anterior).
- [ ] **P2** macOS validado em Mac real (TD-002).
- [ ] **P2** Wayland com portal real em GNOME e KDE (TD-003).
- [ ] **P3** TightVNC 2.x no Windows com imagem preta (TD-009).
- [ ] **P3** Cliente iOS e cliente Web (WASM).
- [ ] **P3** AV1 e FFI estável com bindings (Fase 5 do `PLANO.md`).

## Fase 7: conformidade e confiança

- [ ] **P1** Modelo de ameaças do cenário corporativo (central, AD, Kerberos, host) revisado.
- [ ] **P1** Teste de invasão externo antes da v1.0 corporativa.
- [ ] **P1** SBOM em cada release e builds reproduzíveis.
- [ ] **P2** Documentação LGPD: aviso ao usuário da máquina, retenção da auditoria, base legal.
- [ ] **P2** Guia de implantação passo a passo (AD, SPN, CA interna, VPN, GPO) com laboratório de teste automatizado (Samba AD em container no CI).

## Ordem sugerida

1. Fase 0 (estabilizar e lançar v0.8.2).
2. Fase 1 e o serviço do Windows da Fase 3 em paralelo (são módulos separados).
3. Fase 2 (Kerberos no central, depois cliente Windows, depois Linux e macOS).
4. Painel web e pacote do central (Fases 4 e 5), que destravam o piloto numa empresa.
5. Restante das Fases 4 a 7 conforme o retorno do piloto.

Marco "piloto corporativo": Fases 0, 1 e 2 (Windows) completas, mais o
serviço do Windows, `require_central`, firewall do instalador e pacote do central.
