# Montagem do laboratório

Montei este laboratório seguindo as instruções do Claude, que atuou como tutor: executei os passos nas minhas máquinas virtuais, mas não projetei a montagem sozinho. Aqui registro o resultado, não um tutorial.

## Componentes

| Máquina | Sistema | Papel | Software |
|---|---|---|---|
| win11-lab | Windows 11 (VM no VirtualBox) | Máquina alvo: gera a telemetria | Sysmon (configuração do SwiftOnSecurity), Splunk Universal Forwarder, Atomic Red Team |
| siem-lab | Ubuntu 24.04 (VM no VirtualBox) | SIEM: recebe e indexa os eventos | Splunk Enterprise 10.4 (licença Trial) |

O Splunk Add-on for Sysmon, instalado no Splunk, extrai campos como `Image`, `CommandLine` e `ProcessGuid`.

## Rede

- Rede host-only 192.168.199.0/24: as VMs só se comunicam entre si e com o computador host.
- O adaptador NAT da VM Windows fica desconectado durante os testes.
- Não há dados nem contas reais nas VMs.

## Caminho dos dados

1. O Sysmon, no Windows, registra eventos como criação de processo (1), criação de arquivo (11) e escrita no registro (13).
2. O Universal Forwarder lê esses eventos e os envia ao Splunk pela porta 9997.
3. O Splunk os indexa no índice `sysmon`.
4. Eu busco por esses campos no Splunk; as buscas usadas estão em [`splunk/queries.md`](../splunk/queries.md) e os relatórios em [`cases/`](../cases/).
