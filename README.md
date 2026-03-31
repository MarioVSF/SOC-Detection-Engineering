# SOC Detection Engineering: Ransomware Defense Evasion (T1562.001)

## Descripción del Proyecto
Este proyecto demuestra la creación de una regla de detección basada en Inteligencia de Amenazas (CTI). A partir del análisis de un incidente real de Ransomware (LockBit), se ha desarrollado una regla Sigma para detectar el uso de binarios legítimos del sistema (LOLBINs) para evadir las defensas.

## Contexto de Inteligencia (CTI)
* **Actor de Amenaza:** Afiliados de LockBit / Ransomware
* **Reporte de Referencia:** [The DFIR Report - Apache ActiveMQ Exploit Leads to LockBit Ransomware](https://thedfirreport.com/2026/02/23/apache-activemq-exploit-leads-to-lockbit-ransomware/)
* **Táctica MITRE ATT&CK:** Defense Evasion (TA0005)
* **Técnica MITRE ATT&CK:** Impair Defenses: Disable or Modify Tools (T1562.001)
* **Comportamiento Detectado:** Uso de `SystemSettingsAdminFlows.exe` para modificar configuraciones de Windows Defender.

## Regla Sigma desarrollada por Mario Velandia
```yaml
title: Evasión de Defensas - Desactivación de Windows Defender vía LOLBIN
id: a1b2c3d4-5e6f-7a8b-9c0d-1e2f3a4b5c6d
status: experimental
description: Detecta el uso del ejecutable legítimo SystemSettingsAdminFlows.exe para modificar o desactivar las configuraciones de Windows Defender.
author: Mario Velandia
date: 2026-03-31
logsource:
    product: windows
    category: process_creation
detection:
    selection:
        Image|endswith: '\SystemSettingsAdminFlows.exe'
        CommandLine|contains|all:
            - 'SystemSettingsAdminFlows.exe'
            - 'Defender'
    condition: selection
falsepositives:
    - Es altamente inusual que este comando se ejecute manualmente por administradores. Cualquier detección debe ser investigada.
level: high
tags:
    - attack.defense_evasion
    - attack.t1562.001