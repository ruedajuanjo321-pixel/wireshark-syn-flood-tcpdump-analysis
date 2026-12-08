# Filtros de Detección: Wireshark y tcpdump

Referencia rápida de filtros utilizados durante el análisis de tráfico para aislar ataques **SYN Flood**, errores de disponibilidad y flujos DNS/HTTP.

## Wireshark (Display Filters)

| Objetivo | Filtro |
| :--- | :--- |
| Detectar paquetes `SYN` sin `ACK` (posible SYN Flood) | `tcp.flags.syn == 1 && tcp.flags.ack == 0` |
| Aislar tráfico desde la IP atacante | `ip.src == 203.0.113.0` |
| Ver conexiones reiniciadas por el servidor (`RST`) | `tcp.flags.reset == 1` |
| Identificar errores de disponibilidad HTTP (`504`) | `http.response.code == 504` |
| Filtrar consultas y respuestas DNS | `dns` |

## tcpdump (Capture / CLI Filters)

```bash
# Capturar únicamente paquetes TCP SYN hacia el puerto 443
tcpdump -ni eth0 'tcp[tcpflags] & tcp-syn != 0 and dst port 443'

# Capturar tráfico DNS (UDP/53) y HTTP (TCP/80)
tcpdump -ni eth0 'port 53 or port 80'

# Inspeccionar tráfico específico hacia/desde una IP sospechosa
tcpdump -ni eth0 host 203.0.113.0 -w syn_flood_evidence.pcap
```
