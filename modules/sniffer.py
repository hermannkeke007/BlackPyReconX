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

from scapy.all import sniff, wrpcap
from scapy.arch import get_if_list, get_if_addr
from rich.console import Console
from rich.table import Table
import threading
import json
import os
import time
import subprocess
import re

console = Console()

# --- Global State Management for the Sniffer Module ---
sniffer_state = {
    "running": False,
    "thread": None,
    "packets": [],
    "raw_packets": [],
    "pcap_output": None,
    "lock": threading.Lock(),
    "output_file": "outputs/sniffed_packets.json"
}

def get_friendly_names():
    """Exécute ipconfig et retourne un mapping IP -> nom convivial."""
    friendly_names = {}
    try:
        # Exécuter ipconfig et capturer la sortie
        result = subprocess.run(["ipconfig"], capture_output=True, text=True, encoding='cp850', errors='ignore')
        output = result.stdout

        # Analyser la sortie pour extraire les noms et les IPs
        current_adapter = None
        for line in output.splitlines():
            if "Carte" in line:
                match = re.search(r'Carte (.*?):', line)
                if match:
                    current_adapter = match.group(1).strip()
            elif "Adresse IPv4" in line and current_adapter:
                match = re.search(r'Adresse IPv4. . . . . . . . . . . . . .: (\S+)', line)
                if match:
                    ip = match.group(1)
                    friendly_names[ip] = current_adapter
                    current_adapter = None # Réinitialiser pour la prochaine carte
    except Exception as e:
        console.print(f"[bold red]Erreur lors de la récupération des noms d'interfaces: {e}[/bold red]")
    return friendly_names

def get_interfaces():
    """Retourne une liste de dictionnaires contenant les détails de chaque interface."""
    interfaces = []
    friendly_names = get_friendly_names()
    
    for iface_name in get_if_list():
        try:
            ip_addr = get_if_addr(iface_name)
            friendly_name = friendly_names.get(ip_addr, "Inconnu")
            interfaces.append({"name": iface_name, "ip": ip_addr, "friendly_name": friendly_name})
        except Exception:
            interfaces.append({"name": iface_name, "ip": "N/A", "friendly_name": "N/A"})
    return interfaces

def packet_callback(packet):
    """Fonction appelée pour chaque paquet capturé."""
    with sniffer_state["lock"]:
        sniffer_state["packets"].append(packet.summary())
        if sniffer_state["pcap_output"]:
            sniffer_state["raw_packets"].append(packet)

def run_sniffer(iface, filter=None, count=0):
    """Lance la capture de paquets dans un thread séparé."""
    global sniffer_state
    sniffer_state["running"] = True
    
    kwargs = {
        'iface': iface,
        'filter': filter,
        'prn': packet_callback,
        'store': False, # Ne pas stocker les paquets en mémoire inutilement
        'stop_filter': lambda p: not sniffer_state["running"]
    }
    if count > 0:
        kwargs['count'] = count

    try:
        sniff(**kwargs)
    except Exception as e:
        console.print(f"[bold red]Erreur dans le thread du sniffer: {e}[/bold red]")
    finally:
        sniffer_state["running"] = False

def start(iface=None, filter=None, count=0, output=None):
    """Démarre la capture de paquets."""
    global sniffer_state
    if sniffer_state["running"]:
        return {"error": "Une capture est déjà en cours."}

    sniffer_state["packets"] = []
    sniffer_state["raw_packets"] = []
    sniffer_state["pcap_output"] = output
    
    effective_iface = iface
    if not effective_iface:
        available_interfaces = get_interfaces()
        if not available_interfaces:
            return {"error": "Aucune interface réseau trouvée."}
        first_valid_iface = next((iface_info for iface_info in available_interfaces if iface_info.get("ip") != "N/A"), None)
        if not first_valid_iface:
             return {"error": "Aucune interface avec une adresse IP valide n'a été trouvée."}
        effective_iface = first_valid_iface['name']

    sniffer_state["thread"] = threading.Thread(target=run_sniffer, args=(effective_iface, filter, count), daemon=True)
    sniffer_state["thread"].start()
    
    return {"message": f"Capture démarrée sur l'interface {effective_iface}."}

def stop(session_dir=None):
    """Arrête la capture de paquets et sauvegarde les résultats."""
    global sniffer_state
    if not sniffer_state["running"]:
        # Tenter de joindre un thread qui pourrait s'être terminé tout seul
        if sniffer_state["thread"] and sniffer_state["thread"].is_alive():
            sniffer_state["thread"].join(timeout=1)
    else:
        sniffer_state["running"] = False
        if sniffer_state["thread"]:
            sniffer_state["thread"].join(timeout=2)
    
    saved_files = []
    if sniffer_state["pcap_output"] and sniffer_state["raw_packets"]:
        pcap_path = sniffer_state["pcap_output"]
        pcap_dir = os.path.dirname(pcap_path)
        if pcap_dir:
            os.makedirs(pcap_dir, exist_ok=True)
        wrpcap(pcap_path, sniffer_state["raw_packets"])
        saved_files.append(pcap_path)

    if sniffer_state["packets"]:
        # Si aucun répertoire de session n'est fourni, on sauvegarde dans 'outputs' par défaut
        if session_dir:
            os.makedirs(session_dir, exist_ok=True)
            output_file = os.path.join(session_dir, "sniffer_results.txt")
        else:
            # Comportement de repli pour garantir que les données ne sont pas perdues
            os.makedirs("outputs", exist_ok=True)
            timestamp = time.strftime("%Y%m%d-%H%M%S")
            output_file = os.path.join("outputs", f"sniff_{timestamp}.txt")
        
        with open(output_file, "w", encoding='utf-8') as f:
            for packet_summary in sniffer_state["packets"]:
                f.write(packet_summary + "\n")
        saved_files.append(output_file)
        
        return {"message": f"Capture arrêtée. Rapport sauvegardé : {', '.join(saved_files)}"}
    
    return {"message": "Capture arrêtée. Aucun paquet capturé."}

def get_status():
    """Retourne les paquets capturés."""
    with sniffer_state["lock"]:
        packets = sniffer_state["packets"][:]
        sniffer_state["packets"] = []
    sniffer_state["raw_packets"] = []
    sniffer_state["pcap_output"] = output # Vider la liste après lecture
    return {"running": sniffer_state["running"], "packets": packets}
