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

import datetime
import json
import os
import secrets
import threading
import requests
import socket
import socks
from rich.console import Console
from dotenv import load_dotenv, find_dotenv

# Charger les variables d'environnement depuis le fichier .env
load_dotenv(find_dotenv())

console = Console()

CONFIG_FILE = os.path.join(os.path.dirname(__file__), '..', 'config.json')
OUTPUTS_BASE_DIR = os.path.join(os.path.dirname(__file__), '..', 'outputs')

# Variable globale pour stocker le répertoire de session actuel
current_session_dir = None
_status_lock = threading.Lock()
_session_lock = threading.Lock()

def log_message(level: str, message: str):
    """
    Affiche un message de log formaté avec rich.
    """
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    level_map = {
        '+': ("[bold green][+][/bold green]", "green"),
        '-': ("[bold red][-][/bold red]", "red"),
        '*': ("[bold blue][*][/bold blue]", "blue"),
        '!': ("[bold yellow][!][/bold yellow]", "yellow")
    }
    icon, color = level_map.get(level, ("", ""))
    console.print(f"{icon} {now} - {message}")

def load_config():
    """Charge la configuration depuis config.json."""
    default_config = {
        "use_tor": False,
        # Les clés API ne sont plus stockées ici, mais dans .env
        "wordlists": {
            "common_paths": "data/common_paths.txt",
            "darkc0de_usernames": "data/darkc0de.txt",
            "passwords": "data/passwords.txt",
            "usernames": "data/usernames.txt"
        }
    }
    
    if not os.path.exists(CONFIG_FILE):
        # Enregistre un fichier de config par défaut sans clés API
        with open(CONFIG_FILE, 'w') as f:
            json.dump(default_config, f, indent=4)
        return default_config
    try:
        with open(CONFIG_FILE, 'r') as f:
            config = json.load(f)
            # Nettoyer l'ancienne section api_keys si elle existe
            if "api_keys" in config:
                del config["api_keys"]
            # S'assurer que la section wordlists existe et a toutes les clés
            if "wordlists" not in config:
                config["wordlists"] = {}
            for key, value in default_config["wordlists"].items():
                if key not in config["wordlists"]:
                    config["wordlists"][key] = value
            return config
    except (json.JSONDecodeError, FileNotFoundError):
        return default_config


def save_config(config_data):
    """Sauvegarde la configuration dans config.json."""
    with open(CONFIG_FILE, 'w') as f:
        json.dump(config_data, f, indent=4)

API_KEY_ENV_ALIASES = {
    'shodan': ('SHODAN_API_KEY', 'SHODAN'),
    'shodan_api_key': ('SHODAN_API_KEY', 'SHODAN'),
    'abuseipdb': ('ABUSEIPDB_API_KEY', 'ABUSEIPDB'),
    'abuseipdb_api_key': ('ABUSEIPDB_API_KEY', 'ABUSEIPDB'),
    'telegram_bot_token': ('TELEGRAM_BOT_TOKEN',),
    'telegram_chat_id': ('TELEGRAM_CHAT_ID',),
}

def get_api_key(key_name):
    """Récupère une clé API depuis les variables d'environnement (.env), avec gestion des alias."""
    normalized = key_name.strip().lower()
    env_names = API_KEY_ENV_ALIASES.get(normalized, (key_name.upper(),))
    for env_name in env_names:
        value = os.getenv(env_name, "").strip()
        if value:
            return value
    return ""

def get_requests_session(force_tor=None):
    """
    Crée et retourne une session `requests` configurée pour utiliser TOR.
    """
    config = load_config()
    use_tor = force_tor if force_tor is not None else config.get('use_tor', False)

    session = requests.session()
    if use_tor:
        log_message('*', "Utilisation de TOR activée. Tentative de connexion via le proxy...")
        proxies = {
            'http': 'socks5h://127.0.0.1:9150', # Port par défaut du Tor Browser
            'https': 'socks5h://127.0.0.1:9150'
        }
        session.proxies = proxies
        try:
            response = session.get("https://api.ipify.org?format=json", timeout=20)
            response.raise_for_status() # Lève une exception pour les codes d'erreur HTTP
            test_ip = response.json().get('ip')
            if test_ip:
                geo_response = session.get(f"https://ipwho.is/{test_ip}", timeout=10)
                geo_response.raise_for_status()
                geo_data = geo_response.json()
                country = geo_data.get('country', 'Inconnu')
                city = geo_data.get('city', 'Inconnue')
                country_code = geo_data.get('country_code', geo_data.get('countryCode', 'UN'))

                log_message('+', f"Connexion via TOR réussie. IP: [bold yellow]{test_ip}[/bold yellow] (Pays: {country}, Ville: {city})")
                # Sauvegarder l'IP et la localisation dans le statut (thread-safe)
                status_file = os.path.join(os.path.dirname(__file__), '..', 'status.json')
                with _status_lock:
                    try:
                        with open(status_file, 'r+') as f:
                            status_data = json.load(f)
                            status_data['tor_ip'] = test_ip
                            status_data['tor_ip_country'] = country
                            status_data['tor_ip_city'] = city
                            status_data['tor_ip_country_code'] = country_code
                            f.seek(0)
                            json.dump(status_data, f, indent=4)
                            f.truncate()
                    except (FileNotFoundError, json.JSONDecodeError):
                        with open(status_file, 'w') as f:
                            json.dump({'tor_ip': test_ip, 'tor_ip_country': country, 'tor_ip_city': city, 'tor_ip_country_code': country_code}, f, indent=4)
            else:
                log_message('!', "Impossible de vérifier l'IP publique de Tor, mais le proxy est actif.")
        except requests.exceptions.ConnectionError as e:
            log_message('-', f"Problème de connexion Internet. Impossible d'établir la connexion. Erreur: {e}")
            raise
        except requests.exceptions.RequestException as e:
            log_message('-', f"Une erreur réseau est survenue lors de la tentative de connexion (Tor ou directe). Erreur: {e}")
            raise
    return session

def create_socket(use_tor):
    if use_tor:
        s = socks.socksocket(socket.AF_INET, socket.SOCK_STREAM)
        s.set_proxy(socks.SOCKS5, "127.0.0.1", 9150)
        return s
    else:
        return socket.socket(socket.AF_INET, socket.SOCK_STREAM)

def get_local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(('10.255.255.255', 1))
        IP = s.getsockname()[0]
    except Exception:
        IP = '127.0.0.1'
    finally:
        s.close()
    return IP

def create_session_dir():
    """
    Crée toujours un nouveau répertoire de session isolé et unique (thread-safe).
    """
    global current_session_dir
    with _session_lock:
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        suffix = secrets.token_hex(3)
        session_name = f"session_{timestamp}_{suffix}"
        new_dir = os.path.join(OUTPUTS_BASE_DIR, session_name)
        os.makedirs(new_dir, exist_ok=True)
        current_session_dir = new_dir
        log_message('*', f"Nouvelle session de scan démarrée : {new_dir}")
        return new_dir

def get_current_session_dir(create=True):
    """
    Retourne le chemin du répertoire de la session actuelle.
    Crée un nouveau répertoire si aucune session n'est active.
    """
    global current_session_dir
    if current_session_dir is None and create:
        return create_session_dir()
    return current_session_dir

def reset_session_dir():
    """
    Réinitialise le répertoire de session, forçant la création d'un nouveau pour le prochain scan.
    """
    global current_session_dir
    current_session_dir = None
