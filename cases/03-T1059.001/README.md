# Caso 03: T1059.001, PowerShell
 
Simulação da sub-técnica T1059.001 (PowerShell) com um comando codificado em Base64, usando o Atomic Red Team, e investigação no Splunk.
 
## Contexto inicial
 
A sub-técnica T1059.001 descreve o uso do PowerShell para execução. Ele também pode baixar e executar scripts ou payloads, inclusive diretamente na memória, sem gravá-los em disco. A descrição da técnica não fala em ofuscação, mas os exemplos de procedimentos do MITRE mostram grupos reais usando PowerShell codificado: o APT29 usou scripts do PowerShell codificados, e o Aquatic Panda executou comandos codificados em Base64.
 
Ao listar os testes do Atomic Red Team para a T1059.001, vi várias opções para a mesma sub-técnica, algumas com comandos codificados. Antes de executar o teste 17, cuja descrição fala em PowerShell ofuscado, revisei os detalhes para verificar se ele precisava baixar algo da internet. Não precisava, e ali vi o comando: `powershell.exe -e` seguido de uma cadeia em Base64. Ao pesquisar, aprendi que esse `-e` é uma abreviatura do parâmetro `-EncodedCommand`, que pode ser escrito de várias formas, e isso vai influenciar a forma de buscar no Splunk.
 
Os comandos são do teste Atomic; a análise da telemetria é minha.
 
![Técnica T1059.001 no MITRE ATT&CK](img/01-mitre-t1059.png)
 
## Hipótese (antes de executar)
 
Esperava ver um evento 1 do Sysmon do `powershell.exe` com `-e` e uma cadeia em Base64 no campo `CommandLine`. Como o parâmetro pode ser abreviado, planejei buscar no Splunk mais de uma variante.
 
## O que aconteceu
 
### Linha do tempo (UTC)
 
Execução de 14/12/2026 às 02:04 UTC (23:04 do dia 13 no horário local). Os GUIDs são desta execução. A tabela está em ordem cronológica, mas a investigação foi feita do `powershell.exe` até a origem.
 
| Hora (UTC) | Evento | Processo | O que mostra | Como liguei |
|---|---|---|---|---|
| 13/12 22:04:37.534 | 1 | powershell.exe | PowerShell aberto pelo `explorer.exe`, de forma interativa; é a janela em que executei o Atomic | GUID buscado em `ProcessGuid` com "All time" (Captura 04b) |
| 02:04:59.585 | 1 | HOSTNAME.EXE | Lançado pelo PowerShell em que executei o Atomic | Busca pelo GUID desse PowerShell em `ParentProcessGuid` (Captura 04) |
| 02:04:59.598 | 1 | whoami.exe | Lançado pelo mesmo PowerShell | Mesma busca |
| 02:04:59.813 | 1 | cmd.exe | `cmd.exe /c powershell.exe -e` seguido da cadeia em Base64; lançado pelo mesmo PowerShell | `ParentProcessGuid` do `powershell.exe` (Captura 02), buscado em `ProcessGuid` |
| 02:04:59.856 | 1 | powershell.exe | `powershell.exe -e` com a cadeia em Base64; lançado pelo `cmd.exe` | Busca por `powershell.exe` excluindo o Forwarder (Captura 02) |
| 02:04:59.910 | 11 | powershell.exe | O mesmo `powershell.exe` criou o arquivo `__PSScriptPolicyTest_….ps1` na pasta Temp do usuário, 54 ms depois de iniciar; não faz parte do ataque | Mesmo `ProcessGuid` do evento 1 desse `powershell.exe` (Captura 05) |
 
## O que revisei e por quê
 
### Captura 02: busca pelo PowerShell
 
Como a T1059.001 é uma sub-técnica de execução com PowerShell, comecei buscando pelo campo `Image` os processos do `powershell.exe` na janela do teste. A primeira busca trouxe muito ruído do `splunk-powershell.exe`, um processo do próprio Splunk Universal Forwarder, então o excluí com `AND NOT *SplunkUniversalForwarder*`. Sobraram dois eventos, e o que chamou minha atenção primeiro foi a linha de comando: `powershell.exe -e` seguido de uma cadeia codificada em Base64. O outro evento (evento 11) analiso na Captura 05.
 
```
index="sysmon" earliest="12/14/2026:02:04:00" latest="12/14/2026:02:07:00" Image="*powershell.exe" AND NOT *SplunkUniversalForwarder* | table _time Image ParentProcessGuid CommandLine
```
 
![Busca pelo powershell.exe sem o ruído do Forwarder](img/02-filtro-powershell.png)
 
### Captura 03: quem lançou o powershell.exe
 
Para encontrar o processo pai, copiei o `ParentProcessGuid` do `powershell.exe` e o busquei no campo `ProcessGuid`. O resultado foi o `cmd.exe`, cuja linha de comando lança o `powershell.exe -e` com a mesma cadeia em Base64.
 
```
index="sysmon" earliest="12/14/2026:02:04:00" latest="12/14/2026:02:07:00" ProcessGuid=*{cdafc323-4ecb-6b1f-6809-000000001000}* | table _time ParentProcessGuid CommandLine
```
 
![cmd.exe, o processo pai do powershell.exe](img/03-cmd-exe.png)
 
### Captura 04: o que o PowerShell do Atomic lançou
 
O `ParentProcessGuid` do `cmd.exe` é o do PowerShell em que executei o Atomic (ver Captura 04b). Busquei esse GUID no campo `ParentProcessGuid` para ver todos os processos que esse PowerShell lançou na janela do teste. Apareceram três: o `HOSTNAME.EXE`, o `whoami.exe` e o `cmd.exe` com o comando do ataque. Como nos casos 01 e 02, o `HOSTNAME.EXE` e o `whoami.exe` aparecem logo antes do comando do teste.
 
```
index="sysmon" earliest="12/14/2026:02:04:00" latest="12/14/2026:02:07:00" ParentProcessGuid=*{cdafc323-1675-6b1f-cf01-000000001000}* | table _time Image CommandLine | sort 0 _time
```
 
![Processos lançados pelo PowerShell do Atomic](img/04-processos-do-powershell-atomic.png)
 
### Captura 04b: a origem do PowerShell do Atomic
 
Para confirmar de onde vinha esse PowerShell, busquei o GUID dele no campo `ProcessGuid`, com o período "All time", porque ele foi aberto antes da janela do teste. O evento 1 mostra que o processo pai é o `explorer.exe`: o PowerShell foi aberto de forma interativa, pela interface do Windows. Fui eu que o abri, às 22:04:37 UTC do dia 13 (19:04 no horário local), e foi nele que executei o Atomic cerca de quatro horas depois.
 
```
index="sysmon" ProcessGuid="{cdafc323-1675-6b1f-cf01-000000001000}" | table _time EventID Image CommandLine ParentImage | sort 0 _time
```
 
![Origem do PowerShell do Atomic: explorer.exe](img/04b-processos-do-powershell-atomic.png)
 
### Captura 05: o evento 11
 
Esta captura repete a busca da Captura 02, agora com as colunas `EventID`, `ProcessGuid` e `TargetFilename`. O evento 11 é a criação de um arquivo temporário, `__PSScriptPolicyTest_fk405ff4.0qp.ps1`, na pasta Temp do usuário. Os dois eventos têm o mesmo `ProcessGuid`, então o arquivo foi criado pelo mesmo `powershell.exe` que executou o comando codificado, 54 ms depois de iniciar. Como no caso 02, esse arquivo provavelmente é criado pelo próprio PowerShell ao iniciar, para verificar se há políticas de controle de aplicativos ativas, como o AppLocker ([fonte](https://www.deploymentresearch.com/psscriptpolicytest-script-gets-blocked-by-applocker-in-the-event-log-why-and-what-are-those-files/)). Não faz parte do ataque.
 
```
index="sysmon" earliest="12/14/2026:02:04:00" latest="12/14/2026:02:07:00" Image="*powershell.exe" AND NOT *SplunkUniversalForwarder* | table _time EventID ProcessGuid TargetFilename ParentProcessGuid CommandLine | sort 0 _time
```
 
![Evento 1 e evento 11 do mesmo powershell.exe](img/05-evento11.png)
 
### Captura 06: decodificação no CyberChef
 
Copiei a cadeia em Base64 do campo `CommandLine` da busca anterior no Splunk e a decodifiquei no CyberChef, com as operações From Base64 e Decode text (UTF-16LE). Usei o UTF-16LE porque, numa prática anterior, ao decodificar comandos assim, apareciam caracteres estranhos entre cada letra; naquela ocasião pesquisei e aprendi esse ajuste. O resultado foi um comando do PowerShell ainda ofuscado, em mais de uma camada:
 
```
& (gcm ('ie{0}' -f 'x')) ("Wr"+"it"+"e-H"+"ost 'H"+"el"+"lo, fr"+"om P"+"ow"+"erS"+"h"+"ell!'")
```
 
- **String splitting:** o texto do comando foi dividido em pedaços unidos com `+`.
- **Operador de formatação (`-f`):** `'ie{0}' -f 'x'` coloca o `x` no lugar do `{0}` e monta a palavra `iex`.
 
Para entender cada parte, pesquisei os comandos e testei variações no meu computador, fora do laboratório, já que o comando só imprime texto:
 
- `iex` executa como código o texto formado pelos pedaços unidos.
- `&` indica ao PowerShell que o que vem depois é um comando. É necessário porque o nome `iex` não está escrito diretamente, e sim montado com o `-f`; sem o `&`, o PowerShell o trataria só como texto.
- `gcm` (Get-Command) busca o comando pelo nome, mas não era necessário: sem ele, o comando funcionou igual.
 
![Decodificação no CyberChef](img/06-cyberchef.png)
 
Também comparei o comando ofuscado com a forma direta, `Invoke-Expression "Write-Host 'Hello, from PowerShell!'"`: os dois imprimem o mesmo. A ofuscação muda a aparência do comando, não o que ele faz.
 
![Comando ofuscado e forma direta, com o mesmo resultado](img/06b-teste-no-pc.png)
 
### Captura 07: T1027.010 no MITRE
 
Depois de confirmar que o comando estava ofuscado, busquei no MITRE para ter mais contexto e encontrei a sub-técnica T1027.010 (Command Obfuscation), da tática Stealth. A própria página cita duas formas que encontrei neste caso: a codificação em Base64 e o string splitting, com o exemplo `"Wor"+"d.Application"`. Faz sentido que a execução venha acompanhada de ofuscação: muitas vezes o atacante quer esconder o comando para não ser detectado por antivírus ou por regras que procuram palavras específicas. Os exemplos de procedimentos da T1059.001 também mostram vários grupos usando PowerShell codificado ou ofuscado.
 
![Sub-técnica T1027.010 no MITRE ATT&CK](img/07-mitre-t1027.png)
 
### Captura 08: busca pelas variantes do parâmetro
 
O parâmetro `-EncodedCommand`, que recebe o comando em Base64, pode ser abreviado. Antes deste caso eu só conhecia a forma completa; se tivesse buscado só por ela, não teria encontrado o evento, porque o teste usou `-e`. Quando vi o `-e` nos detalhes do teste, ainda não sabia que era uma abreviatura. Pesquisei e encontrei as formas mais comuns: `-e`, `-ec`, `-en`, `-enc` e `-EncodedCommand`. Para cobrir todas numa só busca, usei o operador `IN` do Splunk, que encontra os eventos em que o campo corresponde a qualquer um dos valores da lista. Coloquei um espaço depois de cada variante (por exemplo `"*-e *"`): sem ele, `*-e*` também encontraria outros parâmetros que começam com `-e`, como o `-ExecutionPolicy`. A busca trouxe um evento: o do teste, feito com `-e`. Essa é a base da regra de alerta.
 
```
index="sysmon" earliest="12/14/2026:02:04:00" latest="12/14/2026:02:07:00" Image="*powershell.exe" AND NOT *SplunkUniversalForwarder* AND CommandLine IN ("*-e *", "*-ec *", "*-en *", "*-enc *", "*-EncodedCommand *") | table _time EventID ProcessGuid TargetFilename ParentProcessGuid CommandLine | sort 0 _time
```
 
![Busca pelas variantes do parâmetro -EncodedCommand](img/08-busca-variantes.png)
 
## Regra de alerta
 
Aproveitei o caso para aprender a criar uma alerta no Splunk, com a orientação do Claude. A alerta parte da busca das variantes (Captura 08), com três mudanças: sem `earliest`/`latest`, porque o período é definido na própria alerta; com `EventID=1`, porque é o evento da criação do processo, em que aparece a linha de comando do `powershell.exe`; e com as colunas `host`, `user` e `ParentImage`, para saber rapidamente, ao abrir a alerta, em qual computador, com qual usuário e a partir de qual processo pai o comando foi executado.
 
```
index="sysmon" EventID=1 Image="*powershell.exe" NOT *SplunkUniversalForwarder* CommandLine IN ("*-e *", "*-ec *", "*-en *", "*-enc *", "*-EncodedCommand *") | table _time host user Image CommandLine ParentImage ProcessGuid ParentProcessGuid
```
 
Salvei a busca com Save As → Alert e configurei: execução agendada a cada 5 minutos (cron `*/5 * * * *`), disparo quando houver mais de 0 resultados e severidade Medium, com a ação Add to Triggered Alerts.
 
### O erro: fadiga de alertas
 
Para testar a regra, executei o teste de novo às 00:00:42 UTC de 15/12. A alerta disparou, mas continuou disparando a cada 5 minutos com os mesmos eventos, sem que eu executasse nada novo. Isso se chama fadiga de alertas: uma regra que dispara sem parar acaba sendo ignorada. A causa era o Time Range configurado como "All time": a cada rodada, a busca relia todos os eventos desde o início, inclusive os antigos.
 
![Time Range configurado como All time](img/09-edit-alert-all-time.png)
 
O primeiro disparo, às 00:00 UTC, aconteceu 42 segundos antes da minha nova execução: como o período era "All time", a alerta encontrou o evento da primeira execução, de 14/12, que já estava no Splunk antes de eu criar a regra. A partir das 00:05, cada rodada encontrava dois eventos, o antigo e o novo.
 
### A correção
 
Mudei o Time Range para "Last 5 minutes", igual ao intervalo do cron. Executei o teste mais uma vez, às 00:17:40 UTC: a rodada das 00:20 encontrou só esse evento, e as rodadas seguintes, sem nada novo, não dispararam.
 
O histórico das rodadas mostra o antes e o depois na coluna Events: 1 às 00:00 (só o evento antigo), 2 às 00:05 e às 00:10, 1 às 00:20 (já corrigida) e 0 nas rodadas seguintes.
 
![Histórico das rodadas da alerta (Job Management)](img/10-job-management.png)
 
![Alerta validada: só o evento das 00:17:40](img/11-alerta-validada.png)
 
## Observação adicional
 
- **HOSTNAME.EXE e whoami.exe:** como nos casos 01 e 02, os dois aparecem lançados pelo PowerShell do Atomic logo antes do comando do teste (Captura 04). Com três casos, o padrão reforça a hipótese de que vêm do próprio framework do Atomic Red Team, mas ainda não testei isso.
- **Além da investigação:** neste caso, além de investigar como um analista SOC N1, fiz uma pequena parte do trabalho de engenharia de detecção: criei uma regra a partir do que investiguei, testei, encontrei um erro e o corrigi.
 
## Veredito
 
A hipótese se confirmou: o Sysmon registrou um evento 1 do `powershell.exe` com `-e` e uma cadeia em Base64 no campo `CommandLine`. A T1059.001 indica que o PowerShell pode ser usado para baixar e executar código, mas neste caso não houve download: o comando ofuscado só imprimia "Hello, from PowerShell!" na tela.
 
Encontrei o evento antes de decodificar o Base64: o Sysmon registrou a linha de comando completa, e o parâmetro `-e` seguido de uma cadeia em Base64 já estava visível. A ofuscação esconde o conteúdo do comando, mas não esconde que existe algo escondido. Por isso a regra procura o parâmetro, e não palavras do conteúdo.
 
Como fui eu que executei a simulação, classifico como verdadeiro positivo benigno e não escalaria: a regra detectou exatamente o comportamento que procura, e não havia ameaça.
 
Num caso real, sem saber quem executou, eu escalaria, por dois motivos. Primeiro, a ofuscação em várias camadas mostra a intenção de executar algo escondido, que não seja detectado facilmente. Segundo, o mesmo PowerShell executou o `whoami.exe` e o `HOSTNAME.EXE` segundos antes, o padrão de alguém que está dentro e quer saber quem é e onde está. Escalaria com toda a investigação documentada, e de imediato se o comando decodificado mostrasse, por exemplo, o download de um arquivo. Também escalaria sempre que a análise fosse além do que eu sei.
 
## Limitações e o que eu faria num caso real
 
- Conhecia o teste antes de executar, porque li os detalhes para verificar se precisava de internet. Num SOC real, o analista não sabe de antemão o que vai encontrar.
- A carga do teste é inofensiva (só imprime um texto) e o laboratório tem uma única máquina Windows.
- A regra cobre as abreviaturas mais comuns do `-EncodedCommand`, mas não todas (por exemplo `-enco` ou `-encod`), nem guiões diferentes do hífen.
- Testei as variações do comando decodificado no meu computador, fora do laboratório, porque ele só imprime texto.
 
## O que aprendi neste caso
 
- As abreviaturas do `-EncodedCommand` (`-e`, `-ec`, `-en`, `-enc`) e por que uma regra que procura só a forma completa não basta.
- No começo incluí `-c` na lista de variantes, tentando seguir o padrão das letras, mas `-c` é a abreviatura de `-Command`, outro parâmetro, que não tem relação com o comando codificado. Corrigi isso antes de criar a alerta.
- Que a execução e a ofuscação muitas vezes aparecem juntas (T1059.001 e T1027.010).
- Como o PowerShell monta e executa um comando ofuscado com `+`, `-f`, `&`, `iex` e `gcm`. Precisei pesquisar e testar cada parte para entender.
- Explorei também o uso de curingas com o `gcm`: `gcm i?r` encontrou o comando `iwr` sem que eu escrevesse o nome completo. É outra forma de esconder o nome de um comando, que este teste não usou.
- Criar, testar e corrigir uma regra de alerta no Splunk, e o que é fadiga de alertas.
 
## Melhorias para o próximo caso
 
- Definir antes quais colunas preciso em cada busca: neste caso coloquei na tabela campos desnecessários e tive que ajustar várias vezes.
