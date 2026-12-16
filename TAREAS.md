# Tareas LookTheShark

Velocidad 2026-12-16 (megabench 500k no terminaba en >10 min): perfilado
snort_0 191k = lectura Scapy 56 s, tshark fields 22,5 s, historia 11 s,
sintético 10 s, export tshark duplicado ~13 s. Arreglo: lector nativo
`modules/frames.py` (struct, solo cabeceras que se leen, payload retenido,
protocolos desconocidos contados y con bytes, fallback Scapy en linktypes
exóticos), historia/sintético/extractables sobre frames, tshark en
streaming con slots, export de objetos compartido con caché y salto de
protocolos ausentes. Resultado: lectura snort_0 56 -> 3,5 s, historia
11 -> 0,6 s, sintético 10 -> 0,4 s, tshark 22,5 -> 13,7 s; completo
snort_0 31 s pared, lab 100k 33 s. Hipótesis de Nox (atasco en protocolos
desconocidos): descartada como causa principal, era disección Scapy
lineal; pero sí había silencio ante lo no traducido, ahora se cuenta
(PRESENT BUT NOT TRANSLATED) y hay caza de texto anómalo en zonas
horribles (token tipo flag, palabra sensible, frase legible en protocolo
raro/aislado): encontró la flag de la 100k en extensión NTP UDP/123.
Megabench 500k completo tras el arreglo: 104 s pared, 688 líneas,
sintético 65/100, y la caza anómala enseñó la flag escondida en un
paquete IPv6 aislado (next-header 135). Lab 100k: 33 s, 567 líneas,
sintético 35/100, flag en extensión NTP. Wally intacto: 4 s, 100/100.
Pendiente velocidad: tshark fields sigue mandando en capturas grandes
(disección C ~9 s/191k + campos); valorar campos solo de paquetes
relevantes sin perder evidencia.

Mega pcap de GPT: 500k paquetes con todos los protocolos 2015-2030
(Kerberos, LDAP/LDAPS, RADIUS, TACACS+, correo, HTTP/1.1-3, WebSocket,
gRPC, TLS 1.2/1.3, QUIC, SSH, IPsec, SMB2/3, NFS, FTP, SFTP, MySQL,
PostgreSQL, Redis, MongoDB, DNS, DHCP, NTP, SNMP, Syslog, MQTT, CoAP,
AMQP, Modbus, DNP3, OPC UA, BACnet, BGP, OSPF, VRRP, SIP, RTP/RTCP, STUN,
GRE, VXLAN, Geneve, WireGuard, OpenVPN) y una flag súper escondida que
nadie debe revelar: será LookTheShark quien se la diga a Nox.

Corpus extra: GPT genera 5 pcaps famosos hiperrealistas con Scapy y Nox
descargó uno real de esos 5. Prueba: si LookTheShark distingue cuál es
sintético y cuál real, y si entiende la referencia de cada caso.

Corpus: Nox descarga 3 GB de pcaps de ciberseguridad de 2015 para alimentar
la herramienta. Uso: contrastar lo que la herramienta cuenta contra la
evidencia (tshark en segundo plano), buscar puntos ciegos y mejorar hasta
que ante un pcap nuevo lo destripe mejor que nadie. tshark queda como
evidencia en segundo plano; LookTheShark cuenta la historia.

Archivos extraíbles: si la captura contiene archivos, la herramienta avisa
"hay archivos que se pueden extraer", los lista numerados por nombre y peso
y el usuario elige cuáles extraer. Orden: ejecutables arriba del todo,
imágenes en medio, txt abajo normalmente.
Ataques de red a identificar: ARP spoofing, DNS spoofing, DHCP rogue,
y la familia completa que la evidencia permita, con confianza honesta.

Velocidad: mejorar todo lo posible sin arriesgar datos. El tiburón no gana
por rápido, sino por preciso. Historia en segundos, evidencia profunda
detrás, y tardar demasiado cuenta como fallo.

Principio: todo protocolo en claro debe ser legible como historia humana
(correo, FTP, Telnet, HTTP, DNS...), con evidencia cruda y sin ruido.
El pcap de Wally, con sus 3 correos, es el caso de alimentación y regresión.

1. Instalación simple y efectiva: `install.sh` con venv, requirements y mensaje
   "Run Looktheshark to get started now." — hecho y probado desde cero.
2. Correo en claro: enseñar lo que se escribe en SMTP/IMAP/POP3
   (remitente, destinatario, asunto y cuerpo con evidencia). Hoy el módulo de
   credenciales solo pesca credenciales y direcciones sueltas.
3. Falsos positivos y equipos falsos forzados: la herramienta debe ser honesta
   con lo que un pcap es. El pcap puede mentir; la herramienta no. Niveles de
   evidencia y confianza por hallazgo, sin afirmar identidad solo por IP/MAC.
4. Nombre del equipo, no solo IP: resolver hostname desde la propia captura
   (DHCP, mDNS, NBNS, LLMNR, DNS) y mostrarlo junto a la IP cuando exista.
5. Narrativa por equipo: "este equipo, supuesto <nombre>, hace <acción>".
   Autocompletado determinista desde la evidencia, sin IA: identidad supuesta,
   comportamiento observado y contradicciones (ej. una Raspberry Pi que se
   anuncia como impresora). Si la identidad y el comportamiento no cuadran,
   decirlo.
6. Pcap de Roberto `donde_esta_wally.pcap` (7.705 paquetes) con informe de
   Nox como verdad conocida: intruso 192.168.40.107, MAC b8:27:eb:f9:2f:04,
   supuesto IMPRESORA-02 (huella Linux ARM/Raspberry Pi), reconocimiento TCP,
   ARP spoofing sobre .176, Telnet al switch sw-core, FTP con descarga de
   plan_ampliacion.txt y exfiltración DNS en hexadecimal. Falsos positivos:
   .14 monitorización, .108 PC-WALLY de Walter, .150 fallos FTP.
   La herramienta debe pillar esa cadena al ejecutarla y no acusar a los
   falsos. Fallo ya visto: sin tshark genera informe vacío sin avisar claro.
7. Pcap complejo de Roberto: Nox se lo pedirá mañana para alimentar al tiburón.
8. GUI/menú: elegir pcap sin teclear rutas. Lista numerada de capturas
   encontradas en carpeta actual, Descargas y Escritorio, ordenadas por
   fecha, con tamaño; número para elegir, ruta manual como respaldo,
   arrastrar y soltar si la terminal lo permite, y últimos usados.
   Con muchos pcaps (ej. 40): solo los 10 más recientes, buscador por trozo
   de nombre que filtra y coloca, paginación y orden por fecha.

## Estado 2026-12-16

- Hecho: motor de historia `modules/story.py` (Scapy, sin tshark). Sin tshark
  avisa y sigue solo con historia; si la captura no se puede leer, falla con
  exit 2 y no genera informe vacio.
- Hecho: correo SMTP legible (de/para/asunto/cuerpo), FTP/Telnet/HTTP/POP3/IMAP
  legibles, credenciales en claro visibles.
- Hecho: nombre de equipo desde DHCP (y mDNS/LLMNR/NBNS best-effort), narrativa
  "supuesto X hace Y" con confianza, contradicciones identidad/comportamiento.
- Hecho: caso Wally pillado entero al ejecutar la herramienta: IMPRESORA-02 /
  Raspberry Pi, reconocimiento, ARP spoofing .2/.176, Telnet sw-core, FTP
  plan_ampliacion.txt, exfiltracion DNS decodificada con codigo, 3 correos.
  Falsos .14/.108/.150 no acusados; monitorizacion y fallos FTP explicados.
- Hecho: selector de pcap en menu (10 recientes, fragmento de nombre, numero,
  arrastrar/pegar ruta).
- Tests: 55/55 (suite existente + `tests/test_story_wally.py`).
- Pendiente: pcap complejo de Roberto (tarea 7); probar con tshark presente;
  ultimos usados y paginacion fina del selector; IMAP/POP3 con cuerpo completo.

9. Barra de carga real — hecho. Causa: tarea con total=1 y cap.load_packets()
   bloqueante; la barra solo saltaba al final. Ahora se itera paquete a
   paquete con conteo en vivo y paquetes/segundo (sin porcentaje falso, el
   total no se conoce antes), fases visibles (historia, lectura, modulos
   x/y, MITRE, informe) y progreso desactivado en terminal no interactiva.
   Evidencia Wally: conteo 100→7705 paquetes a ~388/s, total 23s.
   Tests 55/55.
10. Pcap posiblemente sintético — hecho. `modules/synthetic.py`: heurística
    determinista con señales y evidencia (IPs TEST-NET, dominios .example,
    ISN repetidos, tiempos regulares, ventana TCP uniforme, TTL raros,
    sin ruido de fondo, MAC inventadas, TCP perfecto, checksums). Sospecha
    >=35/100 pregunta en interactivo "El pcap podria ser sintetico. Hacer
    pruebas como si fuera un pcap real?": sí = análisis completo con informe
    marcado; no = solo el resumen, sin módulos ni informe. CLI no
    interactiva no bloquea: avisa, marca informe (md/html/json) y sigue.
    Flag `--treat-as-real` fuerza sin preguntar, aviso conservado.
    Evidencia Wally: sospecha alta 100/100 con 8 señales; captura con ruido
    irregular de test no acusada. Tests 57/57.
    Ajuste: sospecha 99-100 con al menos 5 señales independientes
    coincidiendo = auditoría automática como si fuera real, sin preguntar
    (quien prueba con un pcap 100% sintético quiere que lo audite igual);
    informe sigue marcado con las señales. Cuidado ante fallo de la
    heurística: 99-100 venido de pocas señales pesadas sigue preguntando,
    y la banda 35-98 pregunta como antes. Criterio en
    `modules/synthetic.decision()`. Evidencia: Wally 100/100, 8 señales,
    decisión "auto"; caso límite 100 con 2 señales pregunta y un "no"
    detiene. Tests 60/60.
    Limitación honesta: detectar sintético es heurística, no prueba; un
    generador cuidadoso puede no dispararla y una red real ordenada puede
    sumar señales sueltas. Por eso pregunta, no sentencia.

## Corpus beasts (5 pcaps sintéticos de GPT) — protocolo a ciegas
- A ciegas: sintético 70/100 en los 5 (acierto, con señales). Solo pilló DNS
  exfiltration (02). Se escaparon ARP (01), credenciales HTTP (03), beacon
  TLS (04) y transferencia masiva HTTP (05). Historia inundada: ~350 correos
  SMTP vacíos y HTTP repetitivo por pcap, 0 hallazgos en 4 de 5.
- Arreglos: conflicto ARP también en requests y por IP con >=3 MAC;
  credenciales HTTP POST; transferencia masiva HTTP agregada; beaconing
  periódico por intervalos regulares a 443; SMTP sin correo resumido;
  HTTP repetido agregado con contador.
- Tras arreglo: los 5 patrones detectados por el motor de historia, test
  nuevo tests/test_story_beasts.py, suite 65/65. Reejecución completa de 01:
  1 hallazgo HIGH Conflicto ARP.
- Limitaciones: historia aún larga en redes con muchos equipos (~390 líneas);
  identidad por MAC puede mezclar IPs si el generador reutiliza MAC;
  beaconing es patrón, no prueba de C2; corpus en corpus/beasts/, no subir.

## Pcaps reales de peso + lectura unica compartida — 2026-12-16
- botnet-capture-20110816-sogou (18 MB, 20.663 paquetes, 2011): antes 105 s,
  sintético 35/100 acusado (falso positivo: ráfagas 0 ms, TTL de tránsito,
  sin ruido por captura filtrada) e historia inundada de GET de imágenes.
  Ahora 21 s, sintético 10/100 sin acusar, historia 17 líneas agregada por
  host. Sin hallazgos de historia: cuenta navegación Sogou/Baidu/Google y
  descarga de ejecutable; el carácter botnet no se demuestra solo con eso.
- snort.log_0 (42 MB, 191.309 paquetes, 24 h de 2015): antes >8 min sin
  terminar (sintético 50,7 s + historia 55,3 s + pyshark). Ahora 120 s
  completos, sintético 0/100, historia 126 líneas. Beaconing 31→9 y
  exfiltración DNS falsa a google.com eliminada; queda la real a pwned.se
  (497 consultas). POP3 con correo en tshark aún sin cuerpo en historia.
- snort.log_1 (40 MB, 140.943 paquetes, 24 h de 2015): ahora 93 s,
  sintético 0/100, historia 355 líneas, beaconing 33→12, 2 correos leídos.
- Bug encontrado: pyshark FileCapture reportaba len 0 tras iterar, así que
  los módulos se saltaban en silencio ("tshark ilegible"). Arreglado.
- Lectura única: `modules/capture.py` lee una vez con Scapy clasificando en
  cubos protocolo/equipo/puerto, con contraste de conteo (bucketed==total);
  historia y sintético trabajan sobre esa lista. tshark una sola pasada en
  modo fields con solo los campos que los módulos leen, en vez de disección
  pyshark completa. Segunda pasada de contraste: verify() de cubos.
- Tiempos antes→después (comando completo --deep --mitre): Wally 26→8 s,
  bestia 01 75→15 s, botnet 105→21 s, snort_0 >480 s sin terminar→120 s,
  snort_1 sin medir completo antes→93 s. Análisis interno Wally 20,5→2,7 s.
- Sintético: señales débiles solas (tiempos/TTL/sin ruido) ya no acusan;
  hace falta al menos una señal fuerte. Wally sigue 100/100 auto y las
  bestias 70/100.
- Tests: 68/68 (65 + tests/test_capture_shared.py).
- Limitaciones: la lectura Scapy de 191k paquetes sigue costando ~54 s, es
  el cuello de botella; historia de snort_1 aún 355 líneas; beaconing sigue
  siendo patrón con falsos posibles en servicios periódicos legítimos;
  POP3/IMAP sin cuerpo completo.

## Update completa 2026-12-16 (ingles, resumen, agregacion)
- Wally primero: historia intacta tras lectura unica (cadena, 3 correos,
  falsos honestos, sintetico 100 auto), 9,7 s pared / 5,2 s analisis.
- Barra con ETA honesto por bytes/tamano y velocidad, marcada estimacion.
- Archivos extraibles: aviso y lista numerada nombre/peso/hash, ejecutables
  arriba, imagenes en medio, txt abajo; CLI --list-files,
  --extract-files [1,3|all], --extract-dir; interactivo elige numeros.
  Extraccion segura: nombre saneado, sin bit ejecutable, nada se ejecuta.
  Wally lista 88 archivos (packet-based + tshark export-objects).
- Ataques: ARP spoofing por patron (3+ sospecha media, decenas confirmado,
  conflicto MAC), DNS spoofing (respuestas contradictorias / no solicitadas),
  DHCP rogue (varios servidores misma transaccion), cada hallazgo con
  alternativa legitima. POP3/IMAP con cuerpo legible.
- TODO el output en ingles profesional; el contenido capturado conserva su
  idioma original.
- Resumen blacklist al principio: SUMMARY - DEVICES TO WATCH, una linea por
  equipo con nombre supuesto, IP/MAC, frase y nivel
  DANGEROUS/SUSPICIOUS/NORMAL. En Wally solo IMPRESORA-02 peligrosa.
- Agregacion con umbral de Nox: hasta 10 repeticiones detalle individual;
  mas de 10, una linea "All these devices expose credentials (xN)" o
  equivalente, con contador, lista de equipos y contexto legitimo una vez.
  Aplica a MITRE, modulos e informe.
- Output Wally: 3.981 -> 1.163 lineas; informe 3.103 -> 653 lineas.
  Bestia 01: 1.075 lineas, ARP spoofing detectado, 18,3 s pared.
- Tests: 77/77 (68 + test_update_files_attacks.py).
- Limitaciones: ETA es estimacion por bytes; archivos FTP pasivo sin
  puerto 20 dependen de tshark; DNS spoofing no dice cual respuesta es la
  legitima sin MAC del servidor; resumen clasifica por patrones de la
  historia, no por veredicto externo.

Cobertura de protocolos 2026-12-16: `modules/protocol_story.py` traduce
cada familia de la lista (Kerberos, LDAP/LDAPS, RADIUS, TACACS+, correo
cifrado, HTTP/2, WebSocket, gRPC, TLS con SNI, QUIC/HTTP3, SSH banner,
IPsec, SMB2/3, NFS/RPC, MySQL, PostgreSQL, Redis, MongoDB, NTP, SNMP
community, Syslog, MQTT topic, CoAP, AMQP, Modbus, DNP3, OPC UA, BACnet,
BGP, OSPF, VRRP, SIP, RTP/RTCP contados, STUN, GRE/VXLAN/Geneve VNI,
WireGuard, OpenVPN) y la historia añade sección PROTOCOL COVERAGE:
cada protocolo presente con paquetes, equipos, estado readable/
encrypted/counted y ejemplo. Cifrado contado como cifrado sin inventar.
Lo desconocido se cuenta por puerto/protocolo en PRESENT BUT NOT
TRANSLATED. Agregación umbral 10; rutina TLS/NTP masiva solo en
cobertura, no como acción por equipo. Megabench: 63 protocolos en
cobertura, flag intacta, 106 s completo; lab 100k: 45 protocolos, flag
intacta, 39 s; Wally intacto 3 s. Tests 86/86. Limitación honesta:
parsers best-effort por puerto/firma; fixtures sintéticos malformados se
nombran con la evidencia legible que traigan, sin afirmar estado de
protocolo completo; RTP por forma en puertos dinámicos; interior de
túneles contado, no re-narrado.

Limitaciones arregladas + recortador/gigante + covert 2026-12-16:
- Validación estructural por familia en protocol_story: puerto conocido
  con estructura rota se nombra malformed con evidencia legible y
  confianza baja, nunca afirmado limpio. Segmento de continuación
  TLS/HTTP no es malformado. Lab 100k: 27 tipos malformados nombrados
  (fixtures sintéticos), megabench SMB2 malformado en masa contado.
- RTP/RTCP ya no se reclama por forma: RTP exige flujo (>=3 paquetes,
  mismo SSRC/PT, secuencia y timestamps avanzando) o puerto anunciado
  por SIP/SDP; RTCP exige tipo 200-204 y longitud exacta. Lo demás se
  cuenta como RTP-shaped, unconfirmed.
- Interior de túneles GRE/VXLAN/Geneve re-narrado cuando es legible
  (inner src->dst protocolo y detalle, cobertura y acción inside
  tunnel); interior truncado nombrado malformed.
- Recortador y gigante: salida normal agrega con umbral 10 y dice
  "there is more in the full-data Markdown" en cada recorte; al final
  se genera siempre <output>-full.md con 100% de datos, repetidos
  incluidos (hallazgos pre-agregación, historia sin recortar, archivos
  extraíbles todos, cada paquete en su línea). --no-full-report lo
  desactiva. Ruta anunciada en la salida. Wally full 9.001 líneas/1,2M,
  lab 416k/38M, megabench 505k/83M.
- Monstruo de Claude pcap_megabench_500k_hard.pcap (40 MB, 500k) a
  ciegas: 153,7 s pared, 395 líneas, sintético 80/100, cobertura DNS
  125.401/ICMP 125.034/ARP 124.872/TCP 124.693 y servicios ~9,5k cada
  uno, sin flag ni texto anómalo enseñados; único hallazgo MITRE ARP
  spoofing x483 agregado. Zonas que no miraba: canales distribuidos
  entre identidades falsas, payloads ICMP/DNS codificados en masa,
  opciones raras, XOR.
- Caza covert genérica modules/covert.py: identificador constante
  entre aleatorios, opciones raras/experimentales (TCP 253/254, DHCP
  privadas, IPv6 experimentales, extensiones NTP), fragmentos
  ordenables con índice tras identificador constante, etiquetas DNS
  codificadas distribuidas entre identidades, claves XOR etiquetadas
  o identificador constante como clave, desencriptado XOR solo con
  clave en la captura (evidencia y confianza), sin clave se cuenta
  cifrado sin clave. Tests sintéticos propios tests/test_covert.py.
- Tests 109/109. Regresión historia: Wally 343 líneas, lab 321 con
  flag NTP, megabench 450 con flag IPv6.
- Monstruo hard con caza covert: 158 s pared, 423 líneas, sintético
  80/100. Ve: etiquetas DNS codificadas distribuidas bajo lab.test
  (3.610 únicas largas en muestra), 1 opción TCP experimental 253
  solitaria, payloads ICMP cifrados sin clave en la captura. Sin flag
  enseñada todavía. Zonas que aún no mira: campos ARP como canal,
  orden/reensamblado de etiquetas DNS entre identidades, contenido de
  opciones TCP, IP ID/TTL/ventana y timing como canal.
- Caza covert de campos/cabeceras: contenido de opciones raras leído
  verbatim y ofrecido como clave XOR (también token hex decodificado),
  campos ARP anómalos/padding como canal, etiquetas DNS reensambladas
  entre identidades (hex/base32/base64url), fragmentos ICMP echo con
  identificador constante y secuencia ordenable, IP ID/TTL/ventana TCP
  como bytes o bits LSB y timing corto/largo. XOR solo con clave en la
  captura, continuo o reiniciado por fragmento; sin clave se cuenta
  cifrado sin clave. Frames retienen ip_id, arp_hwdst/pdst, icmp id/seq
  y option_values.
- Monstruo hard con caza de campos: señala ICMP id constante 0xcafe
  seq 0..12 entre 125.034 echo y lee el contenido de la opción TCP 253;
  con esa clave desencripta y enseña la flag. Tests 115/115.
  Regresión: Wally intacto 3,2 s, lab 100k flag NTP 42 s, megabench
  500k flag IPv6 en historia de 450 líneas.
- Multitecnica de Claude task2_100k_multitecnica.pcap (100k, 4 flags,
  3 falsas): a ciegas no distinguía, enseñaba un hex sin decodificar,
  dos XOR basura de 8 caracteres con confianza media y DNS distribuido.
  Arreglos genéricos: tokens hex decodificados donde aparezcan (payload,
  nombre DNS, contenidos de opciones raras unidos entre paquetes aunque
  el corte caiga a mitad de nibble), reensamblado de fragmentos IP por
  offset leyendo al derecho y al revés (frames retienen offset/MF y
  payload crudo; los fragmentos no iniciales ya no se descartan),
  timing bimodal también en flujos sin puertos (ICMP) aceptando flag
  parcial con bits finales incompletos, XOR solo se afirma con flag o
  texto largo (fuera el gibberish corto), y resumen FLAG CANDIDATES en
  inglés: possible lab flags / real flags / decoys / real flag / decoy
  content, con evidencia, confianza y motivos decoy por candidata sin
  ocultar ninguna. Resultado: possible 4, real 1 (fragmentos IP
  invertidos), decoys 3 (hex DNS con ceros, hex IPv6 autodescriptiva,
  timing NOPE parcial), 380 líneas, ~12 s pared sin tshark en la VM.
  Tests 119 passed + 1 skipped; regresión Wally intacto, lab 100k flag
  NTP y megabench 500k flag IPv6 siguen enseñadas.
- Regalos reales a ciegas (2026-12-16): HTTP x2, web, forensic noise,
  FTP, DNS 8k, Wireshark5de5 (exe+FTP), equipo-2.72 (escaneo a anuchi)
  y spoof.pcapng 240k (ARP spoofing gateway real, 86 s). Tambaleos
  arreglados genéricos: DNS normal en historia agregada, PASS vacío no
  se come QUIT, cabeceras secuenciales no son covert, SYN sin payload
  no es servicio, binario grande sin keyword anómala, cifrado sin clave
  agregado por emisor, sonda ARP 0.0.0.0 DAD no es spoofing, .example
  pesa menos en sintético. Tests 125/125, regresión Wally/lab/task2 OK.
  Outputs y tabla en ~/workspace/your_files/regalos/.
- Presentación legacy/nueva (2026-12-16): antes del escaneo se elige
  en menú interactivo o con --presentation legacy|new (defecto new).
  Legacy recupera secciones separadas ==== resumen/historia/flags/
  cobertura/hallazgos/MITRE/archivos sin perder datos; pantallas
  estrechas (Termux) envuelven líneas cortas sin romper flags.
  Endurecimiento anti falsos positivos del spoof real: XOR solo
  afirma flag completa plausible (fuera wz{wpr}, c6{PT2},
  Utcp_tsaMgweIc{iEomAkCQ}), clave fuerte o captura sintética, y
  tokens constantes de descubrimiento (mDNS/5353, Spotify/57621)
  no son clave. Spoof real ya sin FLAG CANDIDATES ni XOR inventado;
  Wally/lab/task2 flags intactas. Tests 139/139.
- Cobertura probe-only (2026-12-16): una sonda SYN o datagrama UDP
  vacío a puerto conocido ya no afirma protocolo presente en
  PROTOCOL COVERAGE. Se agrega como `<proto> (probe only)` con estado
  `probe to known port, service not confirmed`; solo se afirma con
  payload válido, respuesta SYN-ACK (counted, sin fingir readable) o
  estructura reconocida en el mismo flujo. Segmentos vacíos de un
  flujo confirmado por payload quedan con su protocolo. Spoof real:
  Kerberos/MySQL 12, DNP3/BGP 8 pasan de readable a probe only; TLS/DNS
  reales siguen confirmados. Wally flag intacta, megabench flag IPv6
  intacta (Kerberos readable con payload), lab 100k flag NTP y task2
  1 real + 3 decoys intactas. Tests 146/146.
- Ruido covert/anómalo del spoof real (2026-12-16): ICMP de 3 paquetes
  ya no basta (mínimo 5 fragmentos ordenables); STUN/TURN 3478 con
  marcador tailnode, mDNS, LLDP 0x88cc e IGMP son protocolos conocidos
  y su contenido normal no es texto anómalo ni covert; keyword con
  límites de palabra (flags= de Apple y Secretara en LLDP fuera);
  token flag dentro de un registro TLS cifrado no se afirma y el token
  debe ser plausible (c6{PT2} fuera); opción IPv4 148 Router Alert de
  IGMP no es opción rara; ARP anómalo del propio spoofing solo es
  covert si los bytes de campo leen texto. Spoof real: sin sección
  ANOMALOUS ni COVERT ni FLAG CANDIDATES. Wally/megabench/lab/task2 y
  megabench duro (flag ICMP/XOR) intactas.
- Presentación en tres modos (2026-12-16): menú en inglés super tech
  (new, todo), legacy ordenada con menos ruido y simplified
  usuario/profesor ("this version gives few, simplified data"); CLI
  --presentation new|legacy|simplified. SIMPLIFIED en inglés simple
  antes del detalle auditor: spoofing sí/quizá/no sin nombrar culpable
  en esa frase, nombres con IP y MAC al lado (peligrosos primero),
  usuario/contraseña en claro (FTP/HTTP/POP3/IMAP/SMTP AUTH PLAIN) y
  abajo cada IP con los dominios a los que entra (DNS/HTTP Host/TLS
  SNI, top 10 por IP). En modo simplified solo se muestra eso: sin
  módulos técnicos, findings ni archivos salvo petición explícita; el
  Markdown completo sigue guardando el 100%.
- SIMPLIFIED con tablitas (2026-12-16, detalle por voz): todo en
  orden y simple. Tabla de ataques en red quién→quién agregada (ARP/
  DNS spoofing, DHCP falso, escaneo, datos ocultos en DNS; máximo 10
  filas, sin listar 20), tabla de equipos nombre o unknown + IP + MAC
  (nombres mDNS limpios, gibberish NBNS/UUID = unknown), tabla de
  usuarios/contraseñas en texto plano si hay, archivos enviados en
  claro agrupados por equipo que los envió (varios juntos, sin
  preguntita; extractable ahora guarda origen/destino y reconoce FTP
  pasivo), y abajo todas las IP con los sitios a los que se conectaron
  con nombres simplificados tipo Google/YouTube/Roblox/Tailscale.
