# Análisis Forense en Wireshark: Ataque TCP SYN Flood (DoS)

## 1. Resumen Ejecutivo
Durante la inspección de una captura de tráfico TCP/HTTP dirigida al servidor `192.0.2.1` (puerto `443`), se identificó un ataque de denegación de servicio (**TCP SYN Flood**) originado desde la dirección IP `203.0.113.0`. El envío masivo y repetitivo de paquetes con la bandera `[SYN]` saturó la cola de conexiones del servidor, degradando el servicio hasta provocar respuestas `504 Gateway Time-out` y rechazos `[RST, ACK]` hacia clientes legítimos.

---

## 2. Línea de Tiempo y Evidencia de Paquetes

### A. Línea Base — Tráfico Legítimo Inicial (`3.14s` – `4.01s`)
Antes de que la saturación afectara al servidor, los clientes legítimos completaban correctamente el *Three-Way Handshake* (`SYN` → `SYN, ACK` → `ACK`) y recibían contenido HTTP:

| Paquete | Tiempo (s) | Origen | Destino | Protocolo / Detalle |
| :--- | :--- | :--- | :--- | :--- |
| `#47–#49` | `3.1445` – `3.2469` | `198.51.100.23` | `192.0.2.1` | Handshake TCP completo (`42584 -> 443`) |
| `#50–#51` | `3.2982` – `3.3494` | `198.51.100.23` ↔ `192.0.2.1` | `HTTP` | `GET /sales.html HTTP/1.1` → `HTTP/1.1 200 OK` |
| `#55–#62` | `3.5443` – `4.0184` | `198.51.100.14` ↔ `192.0.2.1` | `TCP / HTTP` | Handshake completo (`14785 -> 443`) y `200 OK` |

### B. Actividad Maliciosa — Ráfaga SYN Flood (`3.39s` – `51.82s`)
- **Origen del ataque:** `203.0.113.0` (puerto origen fijo `54770` → puerto destino `443`).
- **Comportamiento observado:** A partir del paquete `#52` (`3.390692s`), `203.0.113.0` envía decenas de paquetes `TCP [SYN] Seq=0 Win=5792 Len=0` de forma continua hasta el paquete `#214` (`51.823018s`).
- **Respuesta del servidor:** El servidor intenta responder inicialmente con `[SYN, ACK]` (`#53`, `#64`) y posteriormente con `[RST, ACK]` (`#83`, `#89`, `#95`, `#100`, `#103`, `#109`, `#117`, `#124`) sin lograr detener la ráfaga entrante.

### C. Impacto en Clientes Legítimos (`6.23s` – `19.84s`)
Como consecuencia directa de la saturación, las conexiones legítimas comienzan a fallar:

| Paquete | Tiempo (s) | Cliente Afectado | Síntoma Observado |
| :--- | :--- | :--- | :--- |
| `#73, #92` | `6.2305`, `13.9675` | `198.51.100.16` | Servidor responde `443 -> 32641 [RST, ACK]` |
| `#77` | `7.3305` | `198.51.100.5` | Tras `GET /sales.html`, servidor devuelve **`HTTP/1.1 504 Gateway Time-out`** |
| `#80` | `7.3807` | `198.51.100.7` | Servidor responde `443 -> 42584 [RST, ACK]` |
| `#85` | `7.6805` | `198.51.100.22` | Servidor responde `443 -> 6345 [RST, ACK]` |
| `#121` | `19.8447` | `198.51.100.9` | Servidor responde `443 -> 4631 [RST, ACK]` |

---

## 3. Indicadores de Compromiso (IoCs)
- **IP Atacante:** `203.0.113.0`
- **Puerto Origen / Destino:** `54770/TCP` → `443/TCP`
- **Firma de Tráfico:** Ráfaga sostenida de paquetes `SYN` (`Seq=0`, `Len=0`) desde una misma IP sin completar sesiones HTTP.

## 4. Recomendaciones de Mitigación
1. **Bloqueo Perimetral / Rate Limiting:** Bloquear temporalmente `203.0.113.0` en firewall/WAF y aplicar reglas de *rate limiting* para paquetes `SYN` por IP origen.
2. **Protección en Kernel (Linux):** Habilitar **SYN Cookies** (`net.ipv4.tcp_syncookies = 1`) y ajustar `tcp_max_syn_backlog` para evitar el agotamiento de la tabla de conexiones semiabiertas.
3. **Alertas en SIEM/IDS:** Configurar reglas de detección cuando una única IP supere un umbral de paquetes `SYN` sin `ACK` en ventanas de pocos segundos o cuando aumenten los códigos `504` y `RST`.
