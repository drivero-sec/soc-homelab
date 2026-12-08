# Caso 01: T1547.001, Registry Run Keys / Startup Folder

Simulação da sub-técnica T1547.001 (chave Run no registro) com o Atomic Red Team e investigação no Splunk, partindo do efeito até a origem.

## Contexto inicial

T1547.001 é uma sub-técnica do MITRE ATT&CK relacionada à persistência. Confirmei isso na página do MITRE ATT&CK. Uma chave Run do registro faz com que um arquivo seja executado quando o usuário faz login.

O Atomic Red Team simula ataques com técnicas do MITRE ATT&CK. Com ele, pratico como relacionar uma técnica que apareceria em um alerta de SIEM com a evidência que ela deixa e como identificá-la no Splunk.

![Técnica T1547.001 no MITRE ATT&CK](img/01-mitre.png)

## Hipótese (antes de executar)

Esperava ver um evento 13, que indica que um valor foi gravado numa chave do registro. Esperava também um evento 1, que registra a criação do processo reg.exe, logo antes do evento 13. Tinha dúvida se apareceria um evento 11 (criação de arquivo), já que se trata de uma simulação.

## O que aconteceu

### Linha do tempo (UTC)

| Hora (UTC) | Evento | Processo | O que mostra | Como liguei |
|---|---|---|---|---|
| 20:19:58 | 1 | explorer.exe | Explorer iniciado pelo userinit.exe | `ParentProcessGuid` do evento 1 do PowerShell, buscado em `ProcessGuid` |
| 20:20:18.323 | 1 | powershell.exe | Console que lançou o cmd.exe; seu processo pai é o explorer.exe | `ParentProcessGuid` do evento 1 do cmd.exe, buscado em `ProcessGuid` |
| 20:22:33.362 | 1 | cmd.exe | Linha de comando com o `REG ADD`; lançou o reg.exe | `ParentProcessGuid` do evento 1 do reg.exe, buscado em `ProcessGuid` |
| 20:22:33.390 e 20:22:33.394 | 1 e 13 | reg.exe | Evento 1: criação do processo; evento 13: valor gravado na chave Run | `ProcessGuid` do evento 13, buscado em `ProcessGuid` (aparece o evento 1 do mesmo processo) |

A tabela está em ordem cronológica, mas a investigação foi feita no sentido inverso: do efeito (evento 13) até a origem.

## O que revisei e por quê

Parto do evento 13 (a chave Run). O `ProcessGuid` desse evento identifica o processo que a gravou; ao buscá-lo, aparece o evento 1 desse processo. Do evento 1 tomo o `ParentProcessGuid` para saber quem o lançou e repito o passo para subir pela cadeia, até reconstruir todos os comandos executados.

Execução de 07/12/2026. Os GUIDs são desta execução e as capturas mostram o intervalo de tempo de cada busca.

### Captura 02: chaves Run (evento 13)

Filtrei os eventos 13 cujo `TargetObject` contém `CurrentVersion` e `Run`, o que mostra as entradas de registro gravadas para iniciar programas automaticamente. A captura mostra duas entradas: uma do Microsoft Edge e outra do `AtomicRedTeam.exe`, a que nos interessa.

```
index="sysmon" EventID=13 TargetObject="*CurrentVersion*Run*" | table _time Image CommandLine TargetObject Details
```

![Eventos 13 na chave Run](img/02-evento13-run.png)

A entrada do Edge parece legítima porque foi gravada pelo próprio `msedge.exe`, no caminho de instalação padrão do Edge (`Program Files (x86)\Microsoft\Edge`). Isso não significa que seja inofensiva, mas há indícios de que é legítima.

A entrada do `AtomicRedTeam.exe` é suspeita por dois motivos: o valor aponta para uma pasta pouco habitual (`C:\Path\`), diferente da pasta de instalação padrão do Edge; e a chave não foi gravada pelo próprio programa, e sim pelo `reg.exe`, lançado pelo `cmd.exe`, que por sua vez foi lançado pelo PowerShell. Isso é um indício de atividade suspeita, mas sozinho não prova que seja uma ameaça.

### Captura 03: o processo que escreveu a chave

A busca pelo `ProcessGuid` do `reg.exe` mostra dois eventos do mesmo processo: o evento 1, que registra a criação do `reg.exe` com o comando `REG ADD`, e logo em seguida o evento 13, que registra que o valor foi gravado na chave Run. O evento 13 confirma que a escrita aconteceu.

```
index="sysmon" ProcessGuid="{cdafc323-1589-6b17-5601-000000000d00}" | table _time Image CommandLine TargetObject Details
```

![reg.exe, eventos 1 e 13](img/03-reg-exe-eventos-1-y-13.png)

Isso demonstra que a chave Run foi gravada apontando para `AtomicRedTeam.exe`, que seria executado quando o usuário fizesse login. Os dois eventos têm o mesmo `ProcessGuid`, o que mostra que pertencem ao mesmo processo. Por isso sei que o comando lançado é o mesmo que escreveu a chave.

### Captura 04: quem lançou o cmd.exe

Copiei o `ParentProcessGuid` do evento 1 do `reg.exe` e o busquei no campo `ProcessGuid`. Assim apareceu o `cmd.exe`, que foi quem lançou o `reg.exe`.

```
index="sysmon" ProcessGuid="{cdafc323-1589-6b17-5401-000000000d00}" | table _time Image EventID CommandLine ParentImage
```

![cmd.exe e seu pai](img/04-cmd-exe-y-su-padre.png)

O evento 1 do `cmd.exe` mostra a linha de comando `cmd.exe /c REG ADD ...`, que cria a entrada Run para que `AtomicRedTeam.exe` seja executado quando o usuário fizer login. A coluna `ParentImage` mostra que o `cmd.exe` foi lançado pelo PowerShell. Este evento mostra a intenção; a escrita em si só é confirmada na Captura 03 (evento 13).

### Captura 05: linha do tempo do PowerShell

Como o `ParentProcessGuid` do `cmd.exe` é o `ProcessGuid` do PowerShell, usei esse mesmo valor no campo `ParentProcessGuid`. Isso mostra os processos que o PowerShell lançou diretamente, incluindo o `cmd.exe` com o `REG ADD`. A tabela é ordenada com `sort 0 _time`, do evento mais antigo ao mais recente.

(No meu Splunk, esse campo aparece como `parent_process_guid`; no evento original do Sysmon se chama `ParentProcessGuid`.)

```
index="sysmon" parent_process_guid="{cdafc323-1502-6b17-0a01-000000000d00}" | table _time Image CommandLine ParentImage | sort 0 _time
```

![Processos filhos do PowerShell](img/05-linea-de-tiempo-powershell.png)

## Veredito

A hipótese se confirmou: encontrei o evento 1 do `reg.exe` seguido do evento 13 que grava a chave Run. O evento 11 não apareceu, o que faz sentido por se tratar de uma simulação. A entrada é suspeita: aponta para uma pasta pouco habitual e foi gravada pelo `reg.exe`, lançado pelo `cmd.exe`, que veio do PowerShell, embora isso por si só não prove que seja uma ameaça.

A sub-técnica T1547.001 é detectável no Splunk com os filtros adequados. Conhecer a técnica antes de abrir o Splunk ajuda a saber o que esperar e onde procurar, e é uma técnica de persistência comum.

## Limitações e o que eu faria num caso real

- O teste do Atomic Red Team não cria o arquivo em si: executa apenas a técnica no ponto da entrada de registro. Isso é o que o Splunk mostra: a entrada de registro e os processos que a gravaram.
- Os eventos 1 do Sysmon mostram os processos lançados, mas não o que é digitado dentro do PowerShell.
- Num caso real, eu verificaria o arquivo ao qual a chave aponta, por exemplo pelo hash, e investigaria de onde ele veio, por exemplo de um download na internet ou de um e-mail de phishing. Essas origens são hipóteses a verificar, não conclusões.
- Também verificaria qual usuário foi e se o mesmo ocorreu em outros equipamentos.
- Os processos `whoami.exe` e `HOSTNAME.EXE` aparecem como filhos do PowerShell. Provavelmente vêm do próprio framework Atomic Red Team, mas ainda não comprovei isso.

## Melhorias para o próximo caso

- Definir uma janela de tempo explícita e reproduzível desde o início, em vez de "Last 4 hours". Nas buscas por GUID, "All time" é seguro, porque cada GUID identifica um único processo.
- Reunir as buscas na pasta `splunk/` e estudá-las melhor, para escrevê-las com mais fluidez.

Este é o primeiro caso; os próximos devem ser mais fluidos.
