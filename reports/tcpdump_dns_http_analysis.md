# Análisis de Captura `tcpdump`: Flujo DNS, TCP y HTTP

## 1. Propósito del Análisis
Documentar la secuencia completa de comunicación en red capturada con `tcpdump` al acceder a dos sitios web (`yummyrecipesforme.com` y `greatrecipesforme.com`), verificando la correcta resolución de nombres (DNS), el establecimiento de conexión (TCP) y la transferencia de aplicación (HTTP).

---

## 2. Desglose Técnico de Flujos

### Sesión 1: `yummyrecipesforme.com`
1. **Resolución DNS (`14:18:32.192571` – `14:18:32.204388`):**
   - Petición: `your.machine.52444 > dns.google.domain: 35084+ A? yummyrecipesforme.com. (24)` (protocolo **UDP**, puerto `53`).
   - Respuesta: `35084 1/0/0 A 203.0.113.22` — El servidor DNS resuelve el dominio a la IP `203.0.113.22` en ~11.8 ms.
2. **Three-Way Handshake TCP (`14:18:36.786501` – `14:18:36.786529`):**
   - `[S]` (`SYN`): `your.machine.36086 > yummyrecipesforme.com.http` (`seq 2873951608`).
   - `[S.]` (`SYN-ACK`): servidor responde con `ack 2873951609`.
   - `[.]` (`ACK`): cliente confirma `ack 1`.
3. **Solicitud HTTP (`14:18:36.786589`):**
   - `[P.]` (`PSH-ACK`), `length 73: HTTP: GET / HTTP/1.1`, confirmada por el servidor con `[.] ack 74`.

### Sesión 2: `greatrecipesforme.com`
1. **Resolución DNS (`14:20:32.192571` – `14:20:32.204388`):**
   - Petición `21899+ A? greatrecipesforme.com.` → Respuesta `A 192.0.2.17`.
2. **Three-Way Handshake TCP (`14:25:29.576493` – `14:25:29.576524`):**
   - `[S]`, `[S.]`, `[.]` entre `your.machine.56378` y `greatrecipesforme.com.http` (puerto `80`).
3. **Solicitud HTTP (`14:25:29.576590`):**
   - `[P.]`, `length 73: HTTP: GET / HTTP/1.1`, confirmada con `ack 74`.

---

## 3. Observaciones de Seguridad
- Ambos sitios utilizan **HTTP en texto plano (puerto `80`)** en lugar de **HTTPS (`443`)**, lo que expone las cabeceras y contenido en tránsito a inspección o manipulación (*Man-in-the-Middle*).
- **Recomendación:** Implementar cifrado **TLS (HTTPS)** con redirección automática de puerto `80` a `443` y cabecera `Strict-Transport-Security` (HSTS).
