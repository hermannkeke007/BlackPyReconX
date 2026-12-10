# BlackPyReconX - Un framework d'attaque complet
# Copyright (C) 2025 Hermann KEKE
#
# Ce programme est un logiciel libre ; vous pouvez le redistribuer et/ou le
# modifier selon les termes de la Licence publique générale GNU telle que
# publiée par la Free Software Foundation ; soit la version 3 de la Licence,
# soit (à votre choix) toute version ultérieure.
#
# Ce programme est distribué dans l'espoir qu'il sera utile,
# mais SANS AUCUNE GARANTIE ; sans même la garantie implicite de
# QUALITÉ MARCHANDE ou d'ADÉQUATION À UN USAGE PARTICULIER. Voir la
# Licence publique générale GNU pour plus de détails.
#
# Vous devriez avoir reçu une copie de la Licence publique générale GNU
# avec ce programme. Si non, voir <https://www.gnu.org/licenses/>.

import socket
import ssl
import subprocess
import os
import re
import platform
import threading
import time
from queue import Queue
from . import utils

# Liste étendue de ports courants à scanner
COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 993, 995, 1723, 3306, 3389, 5432, 5900, 6379, 8080]

# État global du module de scan
scan_state = {
    "running": False,
    "target": None,
    "target_ip": None,
    "use_tor": False,
    "threads": [],
    "open_ports": [],
    "banners": {},
    "lock": threading.Lock(),
    "port_queue": Queue(),
    "banner_queue": Queue()
}

def port_scan_worker():
    while scan_state["running"] and not scan_state["port_queue"].empty():
        port = scan_state["port_queue"].get()
        try:
            with utils.create_socket(scan_state["use_tor"]) as s:
                timeout = 10 if scan_state["use_tor"] else 1
                s.settimeout(timeout)
                if s.connect_ex((scan_state["target_ip"], port)) == 0:
                    with scan_state["lock"]:
                        scan_state["open_ports"].append(port)
        except (socket.error, utils.socks.ProxyConnectionError, utils.socks.GeneralProxyError):
            pass
        finally:
            scan_state["port_queue"].task_done()

def parse_banner_text(raw_bytes, port):
    """Nettoie et formate la réponse brute reçue d'un service."""
    if not raw_bytes:
        return "Port ouvert (aucune bannière explicite reçue)"
    
    decoded = raw_bytes.decode('utf-8', errors='replace').replace('\r', '').strip()
    
    # Pour les services HTTP / HTTPS, chercher l'en-tête Server
    if port in (80, 443, 8080, 8443, 8000):
        for line in decoded.split('\n'):
            if line.lower().startswith('server:'):
                return line.strip()
        first_line = decoded.split('\n')[0].strip()
        return first_line if first_line else "Service Web actif"
    
    # Pour les autres services (SSH, FTP, SMTP, etc.), prendre la première ligne
    first_line = decoded.split('\n')[0].strip()
    return first_line[:120] if first_line else "Port ouvert (données binaires)"

def get_banner(ip, port, use_tor=False):
    """
    Récupère la bannière du service sur le port spécifié.
    Prend en charge les protocoles à bannière automatique (SSH, FTP, SMTP)
    et les requêtes interactives (HTTP, HTTPS).
    """
    timeout = 6 if use_tor else 2
    try:
        with utils.create_socket(use_tor) as s:
            s.settimeout(timeout)

            # Gestion TLS pour HTTPS
            if port in (443, 8443):
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                try:
                    with ctx.wrap_socket(s, server_hostname=ip) as ss:
                        ss.connect((ip, port))
                        ss.sendall(b"HEAD / HTTP/1.1\r\nHost: " + ip.encode() + b"\r\nUser-Agent: BlackPyReconX/1.0\r\nConnection: close\r\n\r\n")
                        data = ss.recv(1024)
                        return parse_banner_text(data, port)
                except Exception as e:
                    return f"SSL/TLS actif ({e.__class__.__name__})"

            s.connect((ip, port))

            # Sonde HTTP
            if port in (80, 8080, 8000):
                s.sendall(b"HEAD / HTTP/1.1\r\nHost: " + ip.encode() + b"\r\nUser-Agent: BlackPyReconX/1.0\r\nConnection: close\r\n\r\n")
                data = s.recv(1024)
                return parse_banner_text(data, port)

            # Protocoles textuels avec bannière spontanée
            raw_data = b""
            try:
                raw_data = s.recv(1024)
            except socket.timeout:
                pass

            # Si aucune réponse spontanée, envoyer une sollicitation générique
            if not raw_data:
                try:
                    s.sendall(b"\r\n\r\n")
                    raw_data = s.recv(1024)
                except Exception:
                    pass

            return parse_banner_text(raw_data, port)

    except socket.timeout:
        return "Délai d'attente dépassé (timeout)"
    except Exception as e:
        return f"Connexion fermée ({e.__class__.__name__})"

def banner_grab_worker():
    while scan_state["running"] and not scan_state["banner_queue"].empty():
        port = scan_state["banner_queue"].get()
        banner = get_banner(scan_state["target_ip"], port, scan_state["use_tor"])
        with scan_state["lock"]:
            scan_state["banners"][port] = banner
        scan_state["banner_queue"].task_done()

def get_os_from_ttl(ip):
    """
    Estime le système d'exploitation cible à partir du TTL d'un paquet ICMP Echo.
    Supporte Windows et Linux/macOS de manière robuste.
    """
    is_windows = platform.system().lower() == 'windows'
    cmd = ['ping', '-n', '1', '-w', '1000', ip] if is_windows else ['ping', '-c', '1', '-W', '1', ip]
    
    try:
        res = subprocess.run(cmd, capture_output=True, timeout=3)
        stdout = res.stdout.decode('cp850', errors='ignore') if is_windows else res.stdout.decode('utf-8', errors='ignore')
        
        match = re.search(r'ttl[=:]\s*(\d+)', stdout, re.IGNORECASE)
        if match:
            ttl = int(match.group(1))
            if ttl <= 64:
                return f"Linux / Unix / Android (TTL initial estimé: 64, reçu: {ttl})"
            elif ttl <= 128:
                return f"Windows (TTL initial estimé: 128, reçu: {ttl})"
            elif ttl <= 255:
                return f"Équipement réseau / Cisco / Solaris (TTL initial estimé: 255, reçu: {ttl})"
            else:
                return f"Inconnu (TTL reçu: {ttl})"
        return "Non déterminé (aucun TTL reçu ou hôte ne répondant pas au ping)"
    except Exception as e:
        return f"Non disponible ({e.__class__.__name__})"

def start_scan(target, use_tor=False):
    global scan_state
    with scan_state["lock"]:
        if scan_state["running"]:
            utils.log_message('!', "Un scan est déjà en cours.")
            return

        utils.log_message('*', f"Démarrage du scan sur {target}")
        scan_state["running"] = True
        scan_state["target"] = target
        scan_state["use_tor"] = use_tor
        scan_state["open_ports"] = []
        scan_state["banners"] = {}
        scan_state["threads"] = []
        scan_state["port_queue"] = Queue()
        scan_state["banner_queue"] = Queue()

    try:
        scan_state["target_ip"] = socket.gethostbyname(target)
    except socket.gaierror:
        utils.log_message('-', f"Erreur : Impossible de résoudre le nom d'hôte {target}")
        scan_state["running"] = False
        return

    for port in COMMON_PORTS:
        scan_state["port_queue"].put(port)

    for _ in range(50):
        thread = threading.Thread(target=port_scan_worker, daemon=True)
        thread.start()
        scan_state["threads"].append(thread)

    # Attendre la fin du scan de ports pour lancer le banner grabbing
    scan_state["port_queue"].join()

    if scan_state["running"]:
        for port in scan_state["open_ports"]:
            scan_state["banner_queue"].put(port)

        for _ in range(20):
            thread = threading.Thread(target=banner_grab_worker, daemon=True)
            thread.start()
            scan_state["threads"].append(thread)
        
        scan_state["banner_queue"].join()

    if scan_state["running"]:
        stop_scan()

def stop_scan():
    global scan_state
    with scan_state["lock"]:
        if not scan_state["running"]:
            return
        utils.log_message('+', "Arrêt du scan.")
        scan_state["running"] = False
        # Vider les files d'attente pour débloquer les threads
        while not scan_state["port_queue"].empty():
            scan_state["port_queue"].get()
            scan_state["port_queue"].task_done()
        while not scan_state["banner_queue"].empty():
            scan_state["banner_queue"].get()
            scan_state["banner_queue"].task_done()

def get_status():
    with scan_state["lock"]:
        return {
            "running": scan_state["running"],
            "target": scan_state["target"],
            "progress": f"{len(COMMON_PORTS) - scan_state['port_queue'].qsize()}/{len(COMMON_PORTS)} ports scannés",
            "open_ports": len(scan_state["open_ports"])
        }

def run(target, session_dir, use_tor=False):
    if use_tor:
        try:
            utils.get_requests_session(force_tor=True)
        except Exception as e:
            utils.log_message('-', f"Erreur lors de l'initialisation de Tor : {e}")
            return

    start_scan(target, use_tor)

    while get_status()["running"]:
        status = get_status()
        print(f'    [+] Scan en cours sur {status["target"]} | {status["progress"]} | {status["open_ports"]} ports ouverts trouvés      ', end='\r')
        time.sleep(1)
    print()

    results = f"--- RÉSULTATS DU SCAN POUR {scan_state['target']} ({scan_state['target_ip']}) ---\n\n"
    os_info = get_os_from_ttl(scan_state['target_ip'])
    results += f"[+] Détection de l'OS (via TTL) : {os_info}\n"
    try:
        rev_dns = socket.gethostbyaddr(scan_state['target_ip'])
        results += f"[+] Reverse DNS : {rev_dns[0]}\n"
    except socket.herror:
        results += "[+] Reverse DNS : Aucune entrée trouvée\n"
    
    results += "\n--- SCAN DE PORTS TCP ---\n"
    if scan_state["open_ports"]:
        results += "Ports ouverts :\n"
        scan_state["open_ports"].sort()
        for port in scan_state["open_ports"]:
            banner = scan_state["banners"].get(port, "Erreur inconnue lors de la récupération.")
            results += f"  [>] Port {port}/tcp : OUVERT | Bannière : {banner}\n"
    else:
        results += "Aucun port ouvert trouvé parmi les ports courants.\n"

    output_path = os.path.join(session_dir, 'scan_results.txt')
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(results)

    utils.log_message('+', f"Résultats du scan enregistrés dans {output_path}")
    print(results)
