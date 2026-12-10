# Buscas SPL usadas nos casos

Buscas do Splunk usadas nos relatórios, na ordem em que aparecem. Cada seção aponta para o caso onde a busca é explicada, com a captura de tela.

Notas:
- Os GUIDs (`ProcessGuid`) são de cada execução (07/12/2026 no caso 01 e 09/12/2026 no caso 02). Em outro laboratório serão diferentes.
- Buscas por GUID funcionam com "All time", porque cada GUID identifica um único processo. As demais usam uma janela de tempo explícita (`earliest` e `latest`).
- No meu Splunk, o campo do pai aparece como `ParentProcessGuid` e também como `parent_process_guid`; os dois funcionam. No evento original do Sysmon se chama `ParentProcessGuid`.

## Padrão de investigação

O método é o mesmo nos dois casos: parto do efeito, identifico o processo pelo `ProcessGuid` e subo pelo `ParentProcessGuid`.

```
# 1. Do efeito ao processo: achar o evento e copiar o ProcessGuid
index="sysmon" EventID=<n> <filtro> | table _time Image CommandLine ProcessGuid

# 2. Todos os eventos de um processo
index="sysmon" ProcessGuid="{<GUID>}" | table _time EventID Image CommandLine ParentImage ParentProcessGuid | sort 0 _time

# 3. Quem lançou o processo: copiar o ParentProcessGuid e repetir o passo 2 com ele no campo ProcessGuid

# 4. O que um processo lançou: buscar o GUID no campo do pai
index="sysmon" ParentProcessGuid="{<GUID>}" | table _time Image CommandLine | sort 0 _time
```

## Caso 01: T1547.001 ([relatório](../cases/01-T1547.001/))

Chaves Run do registro (evento 13):

```
index="sysmon" EventID=13 TargetObject="*CurrentVersion*Run*" | table _time Image CommandLine TargetObject Details
```

Eventos do `reg.exe` (1 e 13), pelo `ProcessGuid` do evento 13:

```
index="sysmon" ProcessGuid="{cdafc323-1589-6b17-5601-000000000d00}" | table _time Image CommandLine TargetObject Details
```

O `cmd.exe` que lançou o `reg.exe`:

```
index="sysmon" ProcessGuid="{cdafc323-1589-6b17-5401-000000000d00}" | table _time Image EventID CommandLine ParentImage
```

Processos lançados pelo PowerShell, em ordem cronológica:

```
index="sysmon" parent_process_guid="{cdafc323-1502-6b17-0a01-000000000d00}" | table _time Image CommandLine ParentImage | sort 0 _time
```

## Caso 02: T1053.005 ([relatório](../cases/02-T1053.005/))

Criação das tarefas (`schtasks.exe`, janela de 1 minuto):

```
index="sysmon" earliest="12/09/2026:17:35:00" latest="12/09/2026:17:36:00" schtasks.exe | table _time Image ProcessGuid ParentProcessGuid CommandLine ParentImage | sort 0 _time
```

O `cmd.exe` que lançou o `schtasks.exe`:

```
index="sysmon" ProcessGuid="{cdafc323-9168-6b19-ae01-000000000e00}" | table _time Image ProcessGuid ParentProcessGuid CommandLine ParentImage
```

O PowerShell (evento 1 e evento 11):

```
index="sysmon" ProcessGuid="{cdafc323-8f70-6b19-0e01-000000000e00}" | table _time Image ProcessGuid ParentProcessGuid CommandLine ParentImage TargetFilename EventID | sort 0 _time
```

Processos lançados pelo PowerShell na janela do teste:

```
index="sysmon" earliest="12/09/2026:17:35:00" latest="12/09/2026:17:36:00" ParentProcessGuid="{cdafc323-8f70-6b19-0e01-000000000e00}" | table _time Image ProcessGuid ParentProcessGuid CommandLine ParentImage | sort 0 _time
```

Execução do `calc.exe` após o reinício (janela do reinício):

```
index="sysmon" earliest="12/09/2026:18:11:00" latest="12/09/2026:18:11:59" calc.exe | table _time Image ProcessGuid ParentProcessGuid CommandLine ParentImage ParentCommandLine user EventID | sort 0 _time
```

Visão completa, da criação das tarefas à execução:

```
index="sysmon" calc.exe | table _time Image ProcessGuid ParentProcessGuid CommandLine ParentImage ParentCommandLine user | sort 0 _time
```
