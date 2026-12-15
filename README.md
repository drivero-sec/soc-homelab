# soc-homelab

Laboratório prático de SOC (nível 1) para estudo: simulo técnicas do MITRE ATT&CK com o Atomic Red Team e pratico como identificá-las e investigá-las no Splunk.

> **Este é um projeto de estudo, não experiência profissional.** Todas as simulações rodam em máquinas virtuais isoladas, sem dados nem contas reais.

## Objetivo

Praticar o fluxo de trabalho de um analista SOC N1: partir de uma técnica ATT&CK, formular uma hipótese, procurar a evidência no Splunk, correlacionar eventos e registrar um veredito.

## Arquitetura

```mermaid
flowchart LR
    subgraph WIN["win11-lab · Windows 11 (VM)"]
        ART["Atomic Red Team"] --> SYS["Sysmon"]
        SYS --> UF["Splunk Universal Forwarder"]
    end
    subgraph UBU["siem-lab · Ubuntu 24.04 (VM)"]
        SPL["Splunk Enterprise<br/>índice sysmon"]
    end
    UF -- "porta 9997 · rede host-only 192.168.199.0/24 (isolada)" --> SPL
```

| Componente | Função |
|---|---|
| win11-lab (VM) | Máquina alvo: o Sysmon gera a telemetria e o Universal Forwarder a envia |
| siem-lab (VM) | Splunk Enterprise (licença Trial): indexa os eventos |
| Atomic Red Team | Executa os testes das técnicas ATT&CK |
| Splunk Add-on for Sysmon | Extrai campos como `Image`, `CommandLine` e `ProcessGuid` |

O adaptador NAT da VM Windows fica desconectado durante os testes.

## Metodologia

Para cada caso:

1. **Hipótese**, antes de executar: o que a técnica faz e que evento Sysmon espero ver.
2. **Execução** do teste Atomic.
3. **Investigação no Splunk**: parto do efeito (por exemplo, o evento 13), identifico o processo pelo `ProcessGuid` e subo pelo `ParentProcessGuid` para montar a cadeia.
4. **Comparação** com a hipótese e **veredito**.
5. **Limitações**: o que a simulação não permite ver e o que eu faria num caso real.

Cada relatório segue a estrutura: o que aconteceu, o que revisei, por quê, veredito.

## Casos

| # | Técnica | Status |
|---|---|---|
| [01](cases/01-T1547.001/) | T1547.001, Registry Run Keys / Startup Folder | concluído |
| [02](cases/02-T1053.005/) | T1053.005, Scheduled Task | concluído |
| [03](cases/03-T1059.001/) | T1059.001, PowerShell (com T1027.010, Command Obfuscation) | concluído |
| 04 em diante | T1136.001, T1070.001 | planejados |

## Estrutura do repositório

- [`setup/`](setup/README.md): resultado da montagem do laboratório (não é um tutorial)
- [`cases/`](cases/): um relatório por técnica
- [`splunk/`](splunk/queries.md): buscas (SPL) usadas nos casos

## Autoria e uso de IA

A análise, as hipóteses e as conclusões são minhas, e os dados vêm do meu próprio laboratório. Como o espanhol é minha língua nativa, uso o Claude (IA da Anthropic) para traduzir e revisar meus textos e como tutor durante o aprendizado. Ele não acrescenta fatos; eu reviso tudo antes de publicar.

## Limitações

- Ambiente pequeno, com um único host e sem usuários reais: faltam o volume e o ruído de uma rede corporativa.
- Os testes Atomic são simulações simples; atacantes reais variam e tentam evadir a detecção.
- Não é um SOC de produção.

## English summary

Hands-on SOC Level 1 study lab. A Windows 11 VM runs Sysmon and the Splunk Universal Forwarder, sending telemetry to a Splunk Enterprise VM. MITRE ATT&CK techniques are simulated with Atomic Red Team and investigated in Splunk. This is a study project, not professional experience. The analysis and conclusions are mine, and the data comes from my own lab. Spanish is my native language, so I use Claude to translate and review my texts and as a tutor while learning. It does not add facts, and I review everything before publishing.
