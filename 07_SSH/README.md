# Despliegue, Hardening Multicapa y Túneles SSH en Ubuntu Server (Proxmox VE)

Documentación operativa y laboratorio práctico sobre la instalación, aseguramiento en profundidad (*hardening*) y uso avanzado de **OpenSSH** sobre **Ubuntu Server** virtualizado en **Proxmox VE**.

El objetivo de esta práctica va más allá de instalar el paquete `openssh-server`: busca dejar el servicio listo para un entorno de producción real —eliminando la autenticación por contraseña, blindando el perímetro con firewall y prevención activa de intrusiones, endureciendo la pila de red del kernel y habilitando auditoría forense— para luego utilizar el mismo canal cifrado como túnel seguro (*Local Port Forwarding*) hacia servicios internos no expuestos a la red.

---

## 1. Marco Teórico y Arquitectura

**SSH (*Secure Shell*)** es un protocolo de capa de aplicación que opera sobre **TCP/22** para administrar equipos remotos, ejecutar comandos y transferir archivos (`scp`, `sftp`, `rsync`) de forma cifrada, reemplazando protocolos históricos en texto plano como Telnet, `rlogin`, `rsh` y FTP.

### Arquitectura de SSH-2 (RFC 4251)

OpenSSH implementa exclusivamente la versión 2 del protocolo (SSHv1 quedó descartada por fallas criptográficas) y se organiza en tres capas:

* **Capa de transporte (RFC 4253):** Gestiona la negociación inicial (*handshake*), la verificación de identidad del servidor mediante su clave de host (`/etc/ssh/ssh_host_*_key.pub`), el cifrado simétrico de la sesión y la integridad de los mensajes.
* **Capa de autenticación de usuario (RFC 4252):** Dirigida por el cliente (*client-driven*). El cliente solicita un método de autenticación (llave pública, contraseña, etc.) y el servidor valida o rechaza la petición.
* **Capa de conexión (RFC 4254):** Multiplexa múltiples canales lógicos sobre una única conexión TCP cifrada (sesión de terminal, transferencias SFTP y túneles de puertos simultáneos).

### Criptografía aplicada al túnel

SSH combina dos esquemas criptográficos para equilibrar seguridad y rendimiento:

1. **Criptografía asimétrica (identidad y handshake):** Usa un par de llaves matemáticas (privada y pública). El servidor demuestra quién es mediante su clave de host (almacenada en `~/.ssh/known_hosts` del cliente para frenar ataques *Man-in-the-Middle*), y el usuario se autentica firmando un desafío con su llave privada sin enviarla nunca por red. Hoy el estándar es **Ed25519** (curva elíptica), más rápido y compacto que RSA, mientras que DSA está obsoleto y deshabilitado.
2. **Criptografía simétrica (tráfico de sesión):** Una vez autenticadas las partes, acuerdan una clave temporal efímera (como `chacha20-poly1305` o `aes256-gcm`) para cifrar todo el flujo de datos de la sesión.

### `ssh.socket` vs. `ssh.service` y obsolescencia de TCP Wrappers

* **Activación por socket en Ubuntu moderno:** En versiones actuales de Ubuntu Server, `openssh-server` suele habilitarse mediante `ssh.socket` (*socket activation* de `systemd`). En ese modo, es `systemd` quien escucha el puerto 22 y lanza `sshd` bajo demanda; el problema operativo es que ignora directivas como `Port` o `ListenAddress` definidas en `sshd_config`. Para control total en servidores dedicados se pasa al demonio tradicional (`ssh.service`).
* **Precedencia en `sshd_config.d/`:** OpenSSH aplica la regla **"primera coincidencia gana"** (*first-match wins*). Como Ubuntu incluye `Include /etc/ssh/sshd_config.d/*.conf` al inicio de `/etc/ssh/sshd_config`, un archivo como `50-cloud-init.conf` puede pisar reglas escritas más abajo. Crear un archivo con prefijo numérico bajo (`01-hardening.conf`) garantiza prioridad y evita que actualizaciones de paquetes sobrescriban el hardening.
* **Fin de TCP Wrappers:** Aunque bibliografía clásica aún menciona `/etc/hosts.allow` y `/etc/hosts.deny` (`libwrap`), las compilaciones actuales de OpenSSH ya no se enlazan contra `libwrap`. El control perimetral por IP hoy corresponde al firewall (`ufw`/`nftables`) y a herramientas dinámicas como `fail2ban`.

### Túneles SSH (*Local Port Forwarding*)

Además de brindar una shell remota, SSH puede encapsular tráfico TCP de otros servicios dentro del puerto 22. Con **Local Port Forwarding (`-L`)**, el cliente abre un puerto en su propia máquina y reenvía todo lo que llega ahí a través del túnel cifrado hasta un servicio interno que solo escucha en `127.0.0.1` o en una subred privada del servidor remoto, evitando exponer bases de datos o paneles administrativos directamente en el firewall.

---

## 2. Estructura del Entorno y Topología

El laboratorio corre sobre una VM dedicada de **Ubuntu Server** desplegada en el almacenamiento `LABS-SSD` de **Proxmox VE**, administrada desde una estación cliente (Windows PowerShell / Linux).

```text
[ Cliente Admin (PC Física) ]                  [ Proxmox VE - HomeLab (LABS-SSD) ]
   IP: 192.168.1.50                               └── VM: ubuntu-ssh-lab (2 vCPU / 2 GB RAM)
   ├── ~/.ssh/id_ed25519_lab (600)                    IP: 192.168.1.20
   └── Túnel local: localhost:8080 ──(TCP/22 SSH)──►  ├── Firewall: UFW (Default Deny + limit TCP/22)
                                                      ├── IPS: Fail2Ban (systemd journal + UFW)
                                                      ├── Demonio: ssh.service (01-hardening.conf)
                                                      ├── Auditoría: auditd + AppArmor + sysctl
                                                      └── Servicio interno: 127.0.0.1:8080 (Python HTTP)
```

Archivos clave intervenidos en el servidor:

```text
/etc/
├── ssh/
│   ├── sshd_config                     # Configuración base (respaldada como .bak)
│   └── sshd_config.d/
│       └── 01-hardening.conf           # Hardening prioritario y regla Match User
├── issue.net                           # Banner legal previo a la autenticación
├── fail2ban/
│   └── jail.local                      # Reglas de detección sobre systemd y bloqueo UFW
├── sysctl.d/
│   └── 99-net-hardening.conf           # Endurecimiento de la pila IPv4 del kernel
└── audit/
    └── rules.d/
        └── ssh.rules                   # Trazabilidad de cambios sobre archivos SSH
```

---

## 3. Implementación Práctica Paso a Paso

### 3.1. Aprovisionamiento base e instalación

Durante la instalación de Ubuntu Server en Proxmox VE (disco VirtIO SCSI con *Discard* y *QEMU Guest Agent* habilitado), se deja **desmarcada** la instalación automática de OpenSSH para desplegarlo y auditarlo manualmente desde la consola noVNC.

```bash
sudo apt update
sudo apt install -y openssh-server vim ufw fail2ban auditd qemu-guest-agent 2>&1 | tee ~/instalacion_ssh.txt
```

Desactivar la activación por socket (`ssh.socket`) y habilitar el demonio persistente (`ssh.service`) para que obedezca todas las directivas de red de `sshd_config`:

```bash
sudo systemctl disable --now ssh.socket
sudo systemctl enable --now ssh.service
sudo systemctl status ssh.service
sudo ss -tulpn | grep :22
```

> **Resguardo previo:** Antes de modificar parámetros de autenticación o firewall, tomar un **Snapshot** en Proxmox VE (`01-base-post-install`) para garantizar reversión inmediata ante cualquier bloqueo.

---

### 3.2. Generación y distribución de llaves Ed25519

Este paso se ejecuta desde el **equipo cliente** antes de desactivar contraseñas en el servidor.

**Desde cliente Linux:**

```bash
ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519_lab -C "lucca@homelab-ssh"
ssh-copy-id -i ~/.ssh/id_ed25519_lab.pub lucca@192.168.1.20
```

**Desde cliente Windows (PowerShell, donde no existe `ssh-copy-id`):**

```powershell
ssh-keygen -t ed25519 -f "$env:USERPROFILE\.ssh\id_ed25519_lab" -C "lucca@homelab-ssh"

Get-Content "$env:USERPROFILE\.ssh\id_ed25519_lab.pub" | ssh lucca@192.168.1.20 "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
```

Si la llave privada tiene *passphrase* (recomendado en producción), se carga en memoria para la sesión con `ssh-agent`:

```bash
eval "$(ssh-agent -s)"
ssh-add ~/.ssh/id_ed25519_lab
ssh-add -l
```

Validar el ingreso exclusivamente con llave antes de continuar:

```bash
ssh -i ~/.ssh/id_ed25519_lab lucca@192.168.1.20
```

---

### 3.3. Hardening de `/etc/ssh/sshd_config` (vía drop-in prioritario)

Detener el demonio, respaldar la configuración original y verificar qué archivos existen en `/etc/ssh/sshd_config.d/`:

```bash
sudo systemctl stop ssh
sudo cp /etc/ssh/sshd_config /etc/ssh/sshd_config.bak
ls -la /etc/ssh/sshd_config.d/
cat /etc/ssh/sshd_config.d/*.conf 2>/dev/null
```

Crear el archivo de endurecimiento con `vim`:

```bash
sudo vim /etc/ssh/sshd_config.d/01-hardening.conf
```

Contenido completo de `/etc/ssh/sshd_config.d/01-hardening.conf`:

```text
# === 1. RED Y ESCUCHA ===
Port 22
AddressFamily inet
ListenAddress 192.168.1.20

# === 2. AUTENTICACION Y CONTROL DE ACCESO ===
PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
UsePAM yes
AuthenticationMethods publickey
AllowUsers lucca
MaxAuthTries 3
MaxSessions 3
LoginGraceTime 30

# === 3. REDUCCION DE SUPERFICIE DE ATAQUE ===
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding no
PermitTunnel no
PermitUserEnvironment no
DebianBanner no

# === 4. HIGIENE DE SESIONES Y AVISO LEGAL ===
ClientAliveInterval 300
ClientAliveCountMax 2
Banner /etc/issue.net

# === 5. CRIPTOGRAFIA MODERNA ===
KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com

# === 6. AUDITORIA Y LOGS ===
SyslogFacility AUTH
LogLevel VERBOSE

# === 7. EXCEPCION CONTROLADA PARA TUNELES LOCALES ===
Match User lucca
    AllowTcpForwarding local
```

> **Decisión de diseño en el bloque `Match User`:** El reenvío TCP queda desactivado globalmente (`AllowTcpForwarding no`) para impedir que cuentas comprometidas hagan *pivoting* hacia la red interna, pero se habilita de forma acotada (`AllowTcpForwarding local`) solo para el usuario administrador que ejecutará túneles `-L`.

Crear el aviso legal previo al inicio de sesión en `/etc/issue.net`:

```bash
sudo vim /etc/issue.net
```

```text
********************************************************************
* ACCESO RESTRINGIDO - SOLO PERSONAL AUTORIZADO                    *
* Toda actividad y conexion es registrada y auditada.              *
********************************************************************
```

Ajustar propiedad y permisos, validar sintaxis (`-t`) y configuración efectiva compilada (`-T`) antes de levantar el servicio:

```bash
sudo chown root:root /etc/ssh/sshd_config /etc/ssh/sshd_config.d/01-hardening.conf /etc/issue.net
sudo chmod 600 /etc/ssh/sshd_config /etc/ssh/sshd_config.d/01-hardening.conf
sudo chmod 644 /etc/issue.net
sudo sshd -t
sudo sshd -T | grep -E "^(port|listenaddress|permitrootlogin|passwordauthentication|kbdinteractiveauthentication|allowusers|maxauthtries|loglevel)"
sudo systemctl start ssh
```

---

### 3.4. Firewall Perimetral Default Deny (`UFW`)

Se deniega todo el tráfico entrante por defecto y se habilita TCP/22 solo desde la subred de administración aplicando `limit` (descarta conexiones si una misma IP abre 6 o más intentos en menos de 30 segundos):

```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw limit from 192.168.1.0/24 to any port 22 proto tcp comment 'SSH Admin LAN con rate-limit'
sudo ufw enable
sudo ufw status verbose
```

*(Nota: si se gestiona `nftables` manualmente en lugar de UFW, declarar siempre `table inet filter` para cubrir IPv4 e IPv6 en simultáneo y no dejar expuesta la pila IPv6).*

---

### 3.5. Prevención Activa de Intrusiones (`Fail2Ban`)

Fail2Ban monitorea los eventos de autenticación del journal de `systemd` y, ante intentos reiterados, inserta reglas temporales de bloqueo en el firewall. Nunca se modifica `jail.conf`; la configuración personalizada va en `/etc/fail2ban/jail.local`:

```bash
sudo vim /etc/fail2ban/jail.local
```

```ini
[DEFAULT]
ignoreip = 127.0.0.1/8 ::1 192.168.1.50
backend = systemd
findtime = 10m
maxretry = 3
bantime = 1h
bantime.increment = true
bantime.factor = 2
bantime.maxtime = 1w
banaction = ufw

[sshd]
enabled = true
port    = 22
filter  = sshd
mode    = aggressive
```

* **`backend = systemd`:** Lee directamente desde `journald` (imprescindible en Ubuntu moderno donde `/var/log/auth.log` puede no estar presente o activo).
* **`mode = aggressive`:** Como las contraseñas están deshabilitadas, el modo normal no alcanza; el modo agresivo también contabiliza rechazos de negociación `publickey`, usuarios inválidos y desconexiones previas a autenticar.
* **`bantime.increment = true`:** Aplica penalización exponencial (1h, 2h, 4h... hasta 1 semana) sobre IPs reincidentes.

Activar y verificar la jaula:

```bash
sudo systemctl enable --now fail2ban
sudo fail2ban-client status sshd
```

Comandos de operación diaria de Fail2Ban:

```bash
sudo fail2ban-client status                         # Jaulas activas
sudo fail2ban-client status sshd                    # Fallos e IPs baneadas en SSH
sudo fail2ban-client set sshd unbanip 192.168.1.99  # Desbanear una IP
sudo fail2ban-client set sshd banip 192.168.1.99    # Banear manualmente una IP
```

---

### 3.6. Hardening de Kernel (`sysctl`), MAC (`AppArmor`) y Auditoría (`auditd`)

#### Parámetros de red del kernel

```bash
sudo vim /etc/sysctl.d/99-net-hardening.conf
```

```ini
net.ipv4.ip_forward = 0
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.log_martians = 1
```

```bash
sudo sysctl --system
```

#### Control de Acceso Obligatorio (AppArmor)

Verificar que el módulo MAC permanezca activo y en modo *enforce*:

```bash
sudo aa-status
```

#### Trazabilidad de cambios sobre SSH (`auditd`)

Monitorear cualquier escritura (`w`) o alteración de permisos (`a`) sobre la configuración de OpenSSH:

```bash
sudo vim /etc/audit/rules.d/ssh.rules
```

```text
-w /etc/ssh/sshd_config -p wa -k sshd_config_changes
-w /etc/ssh/sshd_config.d/ -p wa -k sshd_config_changes
```

```bash
sudo augenrules --load
sudo systemctl enable --now auditd
sudo auditctl -l
```

Para auditar modificaciones posteriores:

```bash
sudo ausearch -k sshd_config_changes
```

---

### 3.7. Enrutamiento Seguro: Túnel SSH (*Local Port Forwarding*)

Escenario: acceder de forma segura a un servicio interno del servidor que solo escucha en `127.0.0.1:8080` (simulando una base de datos interna o panel administrativo bloqueado por firewall).

**1. Levantar el servicio interno atado exclusivamente al loopback (en el servidor):**

```bash
python3 -m http.server 8080 --bind 127.0.0.1
```

Si desde el cliente se intenta acceder directamente a `http://192.168.1.20:8080`, la conexión es rechazada tanto por el bind en loopback como por UFW.

**2. Abrir el túnel cifrado desde la máquina cliente:**

```bash
ssh -i ~/.ssh/id_ed25519_lab -L 8080:127.0.0.1:8080 -N lucca@192.168.1.20
```

* `-L 8080:127.0.0.1:8080`: abre el puerto local `8080` en el cliente y reenvía todo el tráfico hacia `127.0.0.1:8080` visto desde el servidor remoto.
* `-N`: mantiene el túnel activo sin abrir una shell interactiva.

**3. Comprobar acceso:** Abrir `http://localhost:8080` en el navegador del cliente (o ejecutar `curl -I http://localhost:8080`). El tráfico viaja cifrado por TCP/22 y alcanza el servicio interno sin haber abierto el puerto `8080` en la red.

---

## 4. Validación y Auditoría Post-Despliegue

### Estado interno del stack

```bash
sudo sshd -t
sudo systemctl status ssh ufw fail2ban auditd --no-pager
sudo ss -tulpn | grep :22
sudo journalctl -xeu ssh -n 25
```

### Pruebas de seguridad controladas desde cliente externo

| Prueba | Comando desde cliente | Resultado esperado |
| :--- | :--- | :--- |
| **Bloqueo de `root`** | `ssh root@192.168.1.20` | Muestra banner `/etc/issue.net` y rechaza con `Permission denied (publickey)` |
| **Bloqueo de contraseñas** | `ssh -o PubkeyAuthentication=no lucca@192.168.1.20` | Rechazo inmediato sin solicitar clave (`Permission denied (publickey)`) |
| **Detección Fail2Ban** | 3 intentos fallidos desde una IP fuera de `ignoreip` | IP bloqueada en UFW y listada en `sudo fail2ban-client status sshd` |
| **Auditoría de puertos** | `nmap -sV -p 1-1000 192.168.1.20` | Solo `22/tcp open ssh` sin exponer distribución (`DebianBanner no`); resto `filtered` |
| **Túnel Local (`-L`)** | `curl -I http://localhost:8080` (con túnel activo) | `HTTP/1.0 200 OK` servido desde `127.0.0.1:8080` remoto |

---

## 5. Buenas Prácticas, Permisos y Sanitización para Plantillas

### Matriz de permisos obligatorios

| Ruta | Propietario | Permisos | Motivo |
| :--- | :--- | :--- | :--- |
| `/etc/ssh/sshd_config` y `sshd_config.d/*.conf` | `root:root` | `600` | Evita lectura o manipulación de políticas por usuarios locales |
| `~/.ssh/` | `<usuario>:<usuario>` | `700` | Requerido por `StrictModes yes` |
| `~/.ssh/authorized_keys` | `<usuario>:<usuario>` | `600` | Impide inyección de llaves públicas por terceros |
| `~/.ssh/id_ed25519_lab` (cliente) | `<usuario>` | `600` | OpenSSH ignora llaves privadas con permisos abiertos |
| `~/.ssh/config` (cliente) | `<usuario>` | `600` | Protege alias y rutas de llaves del cliente |

### Sanitización antes de convertir la VM en Template de Proxmox VE

Si esta VM endurecida se clona como plantilla base para futuros laboratorios, **nunca** deben compartirse las claves de host SSH ni el `machine-id` entre clones (provoca falsos positivos de MitM y colisiones de DHCP/D-Bus). En la copia destinada a plantilla, ejecutar antes de apagarla:

```bash
sudo rm -f /etc/ssh/ssh_host_*
sudo truncate -s 0 /etc/machine-id
sudo poweroff
```

Al iniciar un clon nuevo, `systemd` regenerará un `machine-id` único; si las llaves de host no se regeneran automáticamente al arranque, ejecutar `sudo dpkg-reconfigure openssh-server`.

---

## 6. Errores Comunes y Troubleshooting

* **El servidor sigue pidiendo contraseña tras poner `PasswordAuthentication no`:** Algún archivo previo en `/etc/ssh/sshd_config.d/` (como `50-cloud-init.conf`) lo habilita antes. Verificar siempre el valor efectivo real con `sudo sshd -T | grep -i password`.
* **Cambiar el puerto en `sshd_config` no surte efecto en Ubuntu:** `ssh.socket` sigue activo y reteniendo el puerto 22. Deshabilitar `ssh.socket` y habilitar `ssh.service`, luego confirmar con `sudo ss -tulpn`.
* **La llave pública es ignorada sin error claro (`Permission denied (publickey)`):** Revisar permisos de `~/.ssh` (`700`), `~/.ssh/authorized_keys` (`600`) y del directorio home del usuario (no puede tener escritura para grupo/otros). Consultar el motivo exacto en `sudo journalctl -xeu ssh -n 30`.
* **Fail2Ban falla al iniciar en Ubuntu 24.04/26.04:** Por defecto intenta leer `/var/log/auth.log`. Configurar `backend = systemd` en `/etc/fail2ban/jail.local` y validar el filtro con `sudo fail2ban-regex systemd-journal /etc/fail2ban/filter.d/sshd.conf`.
* **El túnel `-L` falla con `administratively prohibited`:** `AllowTcpForwarding no` bloqueó el reenvío. Habilitar `AllowTcpForwarding local` únicamente dentro del bloque `Match User <usuario>` al final de `01-hardening.conf` y recargar `ssh.service`.
* **`WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!`:** Ocurre al reinstalar una VM, cambiar de IP por DHCP o ante un ataque MitM real. Una vez confirmada la causa legítima, limpiar la huella vieja con `ssh-keygen -f ~/.ssh/known_hosts -R 192.168.1.20`.

---

> **Evidencias del laboratorio:** La salida completa de instalación, las capturas de pantalla de la implementación y el archivo de configuración exportado se encuentran adjuntos en el informe `.pdf` / `.txt` de esta misma carpeta.
