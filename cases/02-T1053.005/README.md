# Caso 02: T1053.005, Scheduled Task

Simulação da sub-técnica T1053.005 (tarefa agendada) com o Atomic Red Team e investigação no Splunk.

## Contexto inicial

A T1053.005 é uma sub-técnica de tarefas agendadas. Como o caso 01, é usada para persistência e para escalonamento de privilégios; aqui se soma a execução. Nesta ocasião faço de novo uma simulação com o Atomic Red Team, para praticar como identificar esse tipo de situação no Splunk e investigá-la da melhor maneira.

Os comandos são do teste Atomic; a análise da telemetria é minha.

![Técnica T1053.005 no MITRE ATT&CK](img/01-mitre.png)

## Hipótese (antes de executar)

Antes de executar, consultei a página do MITRE para conhecer melhor a sub-técnica. Só de saber que é uma tarefa agendada, já dava para imaginar que ela poderia ser criada pela linha de comando, com o `schtasks.exe`, ou pela interface gráfica, nas Ferramentas Administrativas do Painel de Controle. O MITRE cita ainda outras formas, como WMI e o PowerShell, e outras que ainda não conheço e vou estudar no futuro. Sabendo disso, o ponto de partida seria buscar o `schtasks.exe` no Splunk. Esperava ver um evento 1 da execução do `schtasks.exe` e, a partir dele, seus processos pai. Na hora, não sabia se a tarefa chegaria a ser executada, por ser uma simulação.

## O que aconteceu

### Linha do tempo (UTC)

Execução de 09/12/2026. Os GUIDs são desta execução.

Comecei a investigação buscando o `schtasks.exe`, o programa que cria a tarefa agendada, e a partir dele fui subindo pelos processos pai até encontrar a raiz da árvore de processos. Depois reiniciei a máquina para ver se apareceria algum log como consequência do que foi simulado, porque, sendo uma simulação, eu não sabia se a tarefa chegaria a ser executada. A tabela está em ordem cronológica, mas a investigação foi feita do `schtasks.exe` até a origem.

#### Criação das tarefas

| Hora (UTC) | Evento | Processo | O que mostra | Como liguei |
|---|---|---|---|---|
| 17:27:12.770 | 1 | powershell.exe | Console PowerShell aberto; seu processo pai é o `explorer.exe` | `ParentProcessGuid` do evento 1 do `cmd.exe`, buscado em `ProcessGuid` (Captura 03b) |
| 17:27:13.273 | 11 | powershell.exe | O próprio PowerShell criou o arquivo `__PSScriptPolicyTest_….ps1` na pasta Temp do usuário, 0,5 s depois de abrir; não faz parte do teste | Mesmo `ProcessGuid` do evento 1 do PowerShell (Captura 03b) |
| 17:35:36.186 | 1 | HOSTNAME.EXE | Lançado pelo PowerShell logo antes do `cmd.exe` (ver Observação adicional) | `ParentProcessGuid` igual ao `ProcessGuid` do PowerShell (Captura 04) |
| 17:35:36.199 | 1 | whoami.exe | Lançado pelo PowerShell logo antes do `cmd.exe` (ver Observação adicional) | `ParentProcessGuid` igual ao `ProcessGuid` do PowerShell (Captura 04) |
| 17:35:36.421 | 1 | cmd.exe | Linha de comando com dois `schtasks /create` unidos por `&`; lançado pelo PowerShell | `ParentProcessGuid` do evento 1 do `schtasks.exe`, buscado em `ProcessGuid` (Captura 03) |
| 17:35:36.469 | 1 | schtasks.exe (OnLogon) | Comando de criação da tarefa `T1053_005_OnLogon`, disparada no logon do usuário | Busca por `schtasks.exe` numa janela de 1 minuto (Captura 02) |
| 17:35:36.508 | 1 | schtasks.exe (OnStartup) | Comando de criação da tarefa `T1053_005_OnStartup`, disparada na inicialização do sistema, com `/ru system` | Busca por `schtasks.exe` numa janela de 1 minuto (Captura 02) |

#### Execução após o reinício (feito manualmente)

| Hora (UTC) | Evento | Processo | O que mostra | Como liguei |
|---|---|---|---|---|
| 18:11:19.893 | 1 | cmd.exe (SYSTEM) | `cmd.exe /c calc.exe`, lançado pelo `svchost.exe` do serviço Agendador de Tarefas (`-s Schedule`) | Busca por `calc.exe` numa janela de 1 minuto (Captura 05), colunas `ParentImage` e `ParentCommandLine` |
| 18:11:21.809 | 1 | calc.exe (SYSTEM) | `calc.exe` em `C:\Windows\System32`, lançado pelo `cmd.exe` anterior | `ParentProcessGuid` igual ao `ProcessGuid` do `cmd.exe` (SYSTEM) |
| 18:11:21.915 | 1 | cmd.exe (vboxuser) | O mesmo `svchost.exe` (mesmo `ParentProcessGuid`) lançou este `cmd.exe`, agora como vboxuser | Captura 05, coluna `ParentProcessGuid` |
| 18:11:24.912 | 1 | calc.exe (vboxuser) | `calc.exe` lançado pelo `cmd.exe` do usuário | `ParentProcessGuid` igual ao `ProcessGuid` do `cmd.exe` (vboxuser) |
| 18:11:25.428 | 13 | calc.exe (SYSTEM) | Escrita no registro feita por esse `calc.exe`; não investiguei o que foi escrito | Mesmo `ProcessGuid` do `calc.exe` (SYSTEM) |

Nota: o Splunk mostra o `&` da linha de comando como `&amp;`. No comando real é `&`.

## O que revisei e por quê

Comecei pelo `schtasks.exe` porque era uma das principais pistas que encontrei no MITRE para uma tarefa agendada. Filtrei por janelas de 1 minuto porque fiz o exercício completo, com minhas curiosidades e dúvidas sobre o que aconteceria depois, e isso gerou logs adicionais que, até aquele ponto, não deveriam aparecer. Assim não me perco no exercício. Ligo os processos pelo GUID, e não pelo horário, porque o `ProcessGuid` identifica um processo específico e permite reunir o que o Sysmon registrou sobre ele.

### Captura 02: schtasks.exe

Filtrando por `schtasks.exe`, aparecem os dois comandos executados pelo `cmd.exe` (coluna `ParentImage`): dois comandos de criação de tarefa agendada, uma `OnLogon`, disparada quando o usuário inicia sessão, e outra `OnStartup`, disparada quando o sistema inicia. A `OnStartup` leva `/ru system`, ou seja, roda com a conta SYSTEM, com as permissões do sistema.

```
index="sysmon" earliest="12/09/2026:17:35:00" latest="12/09/2026:17:36:00" schtasks.exe | table _time Image ProcessGuid ParentProcessGuid CommandLine ParentImage | sort 0 _time
```

![schtasks.exe criando as duas tarefas](img/02-busqueda-schtasksexe.png)

### Captura 03: quem lançou o schtasks.exe

O `schtasks.exe` foi lançado pelo CMD: no Splunk, o processo pai (`ParentImage`) dele é o `cmd.exe`. Para chegar aqui, copiei o `ParentProcessGuid` do `schtasks.exe` e busquei em `ProcessGuid`. O `cmd.exe` tem uma única linha de comando com os dois `schtasks /create` unidos por `&`, e o pai dele é o PowerShell.

```
index="sysmon" ProcessGuid="{cdafc323-9168-6b19-ae01-000000000e00}" | table _time Image ProcessGuid ParentProcessGuid CommandLine ParentImage
```

![cmd.exe e seu pai](img/03-busqueda-pp-schtasks.png)

### Captura 03b: o PowerShell

Seguindo a árvore de processos para cima, o `cmd.exe` foi lançado pelo PowerShell, e o pai do PowerShell é o `explorer.exe`: foi aberto de forma interativa pelo usuário, na interface do Windows. Ele tem uma peculiaridade: um evento 11, de arquivo criado. Eu desconhecia isso e pesquisei na internet. Não encontrei documentação oficial da Microsoft. Um blog técnico ([Deployment Research](https://www.deploymentresearch.com/psscriptpolicytest-script-gets-blocked-by-applocker-in-the-event-log-why-and-what-are-those-files/)) explica que os arquivos `__PSScriptPolicyTest*.ps1` servem para determinar em qual Language Mode o PowerShell vai rodar, e um comentário de alguém que diz ter trabalhado na Microsoft afirma que o objetivo é verificar se o AppLocker ou outra tecnologia de controle de aplicações está ativa. O autor do blog avisa que também não achou documentação oficial; por isso, é provavelmente uma verificação do próprio PowerShell sobre políticas de controle de aplicações. O arquivo foi criado pelo próprio `powershell.exe` (mesmo `ProcessGuid`) às 17:27:13, 0,5 s depois de ele abrir e 8 minutos antes do teste (17:35:36), então não faz parte do ataque simulado.

```
index="sysmon" ProcessGuid="{cdafc323-8f70-6b19-0e01-000000000e00}" | table _time Image ProcessGuid ParentProcessGuid CommandLine ParentImage TargetFilename EventID | sort 0 _time
```

![PowerShell, evento 1 e evento 11](img/03b-busqueda-pp-powershell.png)

### Captura 04: o que o PowerShell lançou

Aqui, vendo os processos lançados pelo PowerShell, aparecem `HOSTNAME.EXE` e `whoami.exe` outra vez, como no caso 01. São duas ocorrências, um indício de que podem fazer parte do framework (ver Observação adicional). Também se vê o `cmd.exe` lançado pelo PowerShell, que é o comando de criação das tarefas.

```
index="sysmon" earliest="12/09/2026:17:35:00" latest="12/09/2026:17:36:00" ParentProcessGuid="{cdafc323-8f70-6b19-0e01-000000000e00}" | table _time Image ProcessGuid ParentProcessGuid CommandLine ParentImage | sort 0 _time
```

![Processos filhos do PowerShell](img/04-procesos-powershell.png)

### Captura 05: execução após o reinício

Reiniciei a máquina virtual por curiosidade, para saber se algo realmente seria executado e se a tarefa agendada tinha dado certo, já que se trata de um ataque simulado e eu estava com essa dúvida. Depois do reinício, a calculadora do Windows foi executada. Nos logs, o SYSTEM e o usuário executaram a calculadora por meio de um `cmd.exe` lançado pelo `svchost.exe` com `-s Schedule` na coluna `ParentCommandLine`: esse é o serviço Agendador de Tarefas, que disparou as tarefas criadas antes. O mesmo `svchost.exe` (mesmo `ParentProcessGuid`) lançou as duas cadeias. Também aparece um evento 13 do `calc.exe` (SYSTEM), que não investiguei.

```
index="sysmon" earliest="12/09/2026:18:11:00" latest="12/09/2026:18:11:59" calc.exe | table _time Image ProcessGuid ParentProcessGuid CommandLine ParentImage ParentCommandLine user EventID | sort 0 _time
```

![calc.exe executado pelo Agendador de Tarefas](img/05-reinicio-vm.png)

### Captura 06: linha do tempo completa

Uma visão completa do que aconteceu com a calculadora, da criação da tarefa até a execução depois do reinício: o PowerShell lançou o `cmd.exe`, que lançou o `schtasks.exe` para criar as tarefas. Depois do reinício, o `svchost.exe` lançou o `cmd.exe` (e este, o `calc.exe`) como SYSTEM na inicialização do sistema e também como usuário ao iniciar sessão.

```
index="sysmon" calc.exe | table _time Image ProcessGuid ParentProcessGuid CommandLine ParentImage ParentCommandLine user | sort 0 _time
```

![Linha do tempo completa](img/06-timeline-completa-reinicio-vm.png)

## Observação adicional: whoami.exe e HOSTNAME.EXE

**O que vi:** os processos `whoami.exe` e `HOSTNAME.EXE` foram executados de novo quando rodei o ataque do Atomic Red Team, como no caso 01.

**Hipótese:** já é um padrão, então poderiam fazer parte do framework. Não é uma afirmação, mas o padrão dá mais certeza se aparecerem mais evidências no futuro.

**Como testei:** [PREENCHER: se ainda não testou, diga isso.]

## Veredito

A hipótese se confirmou: encontrei o evento 1 do `schtasks.exe` e, depois do reinício, a execução confirmou que as duas tarefas agendadas foram criadas. Neste caso, não escalaria, porque fui eu que lancei a simulação. Num caso real, escalaria: a tarefa `OnStartup` com `/ru system` roda com permissões de SYSTEM quando o sistema inicia, são dois disparadores (início do sistema e logon do usuário) e tudo foi criado pela cadeia PowerShell → cmd → schtasks. Ao N2 enviaria a linha do tempo com os GUIDs, os usuários envolvidos (vboxuser e SYSTEM) e as linhas de comando completas. A calculadora estava no caminho esperado (`C:\Windows\System32`), mas isso não garante que o arquivo seja legítimo; por isso verificaria também o hash, no mínimo.

## Limitações e o que eu faria num caso real

- Gostaria de ter verificado se a tarefa agendada tinha sido salva antes de comprová-la reiniciando a máquina. A forma de identificar isso seria o evento 4698 do log de segurança do Windows, que o Splunk não recebe, porque só coleto os logs do Sysmon. Fui ver o Visualizador de Eventos da própria VM e o evento 4698 não estava lá. Depois, com o comando `auditpol` (que eu desconhecia e conheci durante a revisão deste caso), verifiquei que a auditoria "Other Object Access Events" estava desativada ("No Auditing"), o que explica a ausência do evento.
- O gatilho só foi observado depois de um reinício feito manualmente.
- Buscar só por `schtasks.exe` não mostraria todas as formas de criar uma tarefa agendada nos logs. Há outras formas que vou investigar no futuro.
- O evento 13 do `calc.exe` não foi investigado.
- O que se digita dentro do PowerShell (por exemplo, o `Set-ExecutionPolicy` que executei antes do teste) não aparece no Sysmon.
- Não verifiquei o hash do `calc.exe`; num caso real, eu o verificaria.

## Melhorias para o próximo caso

- Tirar as capturas de tela enquanto faço a atividade do caso, em vez de filtrar por um momento específico depois, para não confundir.
- Verificar a auditoria de segurança (Other Object Access Events) antes de rodar o teste, para que o evento 4698 seja registrado na VM.
