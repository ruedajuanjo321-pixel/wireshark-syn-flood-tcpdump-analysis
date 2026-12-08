# Análisis de Tráfico de Red: Wireshark SYN Flood + tcpdump

Proyecto de **Análisis de Tráfico de Red y Seguridad Perimetral (Blue Team / SOC)** enfocado en la detección forense de un ataque de denegación de servicio (**TCP SYN Flood**) mediante **Wireshark** y la inspección de resolución DNS, establecimiento de sesiones TCP y tráfico HTTP con **tcpdump**.

## Objetivos Técnicos
- Identificar patrones anómalos de inundación TCP (`SYN Flood`) y su impacto directo en usuarios legítimos (`RST, ACK` y `504 Gateway Time-out`).
- Correlacionar flujos normales de red desde la consulta **DNS (UDP/53)** hasta el *Three-Way Handshake* **TCP** y la petición **HTTP** en capturas de `tcpdump`.
- Documentar filtros prácticos de caza de amenazas (*Threat Hunting*) y medidas de mitigación en firewall y kernel.

## Estructura del Repositorio

```text
wireshark-syn-flood-tcpdump-analysis/
├── reports/
│   ├── wireshark_syn_flood_analysis.md   # Análisis forense del ataque SYN Flood (203.0.113.0 -> 192.0.2.1:443)
│   └── tcpdump_dns_http_analysis.md      # Inspección de flujos DNS, TCP 3-Way Handshake y HTTP GET
├── filters/
│   └── detection_filters.md              # Filtros de Wireshark y tcpdump para detección de DoS/SYN Flood
├── .gitignore
└── README.md
```

## Hallazgos Principales
1. **Detección de TCP SYN Flood (Wireshark):** La IP origen `203.0.113.0` (puerto `54770`) generó una ráfaga sostenida de paquetes `TCP [SYN]` hacia `192.0.2.1:443` entre los segundos `3.39` y `51.82` (paquetes `#52` al `#214`), provocando agotamiento de recursos y fallos de conexión (`[RST, ACK]` y `504 Gateway Time-out`) en clientes legítimos (`198.51.100.5`, `.7`, `.9`, `.16`, `.22`).
2. **Trazabilidad DNS → TCP → HTTP (`tcpdump`):** Verificación de resolución de registros `A` por UDP/53 (`yummyrecipesforme.com` → `203.0.113.22` y `greatrecipesforme.com` → `192.0.2.17`), seguida del *handshake* completo (`[S]`, `[S.]`, `[.]`) y solicitudes `HTTP/1.1 GET /` en el puerto `80`.
