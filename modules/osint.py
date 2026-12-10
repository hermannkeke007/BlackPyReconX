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

import requests
import json
import os
import threading
from modules import utils # Import utils to load config

# La session sera injectée par main.py
session = None

# Variable globale pour stocker les résultats de géolocalisation IP-API
ipapi_geolocation_data = {}

def _normalize_geo_response(raw: dict) -> dict:
    """Normalise une réponse ipwho.is (HTTPS) ou ip-api vers un schéma uniforme."""
    if 'success' in raw:
        conn = raw.get('connection') or {}
        tz = raw.get('timezone')
        tz_id = tz.get('id') if isinstance(tz, dict) else tz
        return {
            'status': 'success' if raw.get('success') else 'fail',
            'message': raw.get('message', 'N/A'),
            'query': raw.get('ip'),
            'country': raw.get('country'),
            'countryCode': raw.get('country_code'),
            'region': raw.get('region_code'),
            'regionName': raw.get('region'),
            'city': raw.get('city'),
            'zip': raw.get('postal'),
            'lat': raw.get('latitude'),
            'lon': raw.get('longitude'),
            'timezone': tz_id,
            'isp': conn.get('isp'),
            'org': conn.get('org'),
            'as': f"AS{conn.get('asn')}" if conn.get('asn') else None,
        }
    return raw

def get_geolocation_formatted(target):
    # Utiliser la session globale si elle est initialisée, sinon créer une session temporaire
    current_session = session if session is not None else requests.Session()
    
    try:
        response = current_session.get(f"https://ipwho.is/{target}", timeout=10)
        response.raise_for_status()
        data = _normalize_geo_response(response.json())
        
        if data.get('status') == 'success':
            return f"--- IPWHO.IS (Géolocalisation HTTPS) ---\n" \
                   f"  Cible: {data.get('query')}\n" \
                   f"  Pays: {data.get('country')} ({data.get('countryCode')})\n" \
                   f"  Région: {data.get('regionName')} ({data.get('region')})\n" \
                   f"  Ville: {data.get('city')}\n" \
                   f"  Code Postal: {data.get('zip')}\n" \
                   f"  Latitude: {data.get('lat')}\n" \
                   f"  Longitude: {data.get('lon')}\n" \
                   f"  Fuseau Horaire: {data.get('timezone')}\n" \
                   f"  ISP: {data.get('isp')}\n" \
                   f"  Organisation: {data.get('org')}\n" \
                   f"  AS: {data.get('as')}\n"
        else:
            return f"--- IPWHO.IS (Géolocalisation HTTPS) ---\n" \
                   f"  Statut: {data.get('status')}\n" \
                   f"  Message: {data.get('message', 'N/A')}\n"
    except requests.exceptions.RequestException as e:
        return f"--- IPWHO.IS (Géolocalisation HTTPS) ---\nErreur: {e}\n"
    except Exception as e:
        return f"--- IPWHO.IS (Géolocalisation HTTPS) ---\nErreur inattendue: {e}\n"

# --- Fonctions pour chaque API (pour le parallélisme) ---

def fetch_ipinfo(target, results_dict, req_session=None):
    active_session = req_session or session
    try:
        response = active_session.get(f"https://ipinfo.io/{target}/json", timeout=10)
        response.raise_for_status()
        results_dict['ipinfo'] = f"--- IPINFO.IO ---\n{json.dumps(response.json(), indent=2)}\n"
    except requests.exceptions.RequestException as e:
        results_dict['ipinfo'] = f"--- IPINFO.IO ---\nErreur: {e}\n"

def fetch_ipapi(target, results_dict, req_session=None):
    global ipapi_geolocation_data # Permettre la modification de la variable globale
    active_session = req_session or session
    try:
        response = active_session.get(f"https://ipwho.is/{target}", timeout=10)
        response.raise_for_status()
        data = _normalize_geo_response(response.json())
        ipapi_geolocation_data = data # Stocker les données brutes
        results_dict['ipapi_raw'] = data # Stocker aussi pour l'affichage brut si nécessaire
        
        if data.get('status') == 'success':
            results_dict['ipapi_summary'] = f"--- IP-API.COM (Résumé Géolocalisation) ---\n" \
                                            f"  Pays: {data.get('country')} ({data.get('countryCode')})\n" \
                                            f"  Région: {data.get('regionName')} ({data.get('region')})\n" \
                                            f"  Ville: {data.get('city')}\n" \
                                            f"  Code Postal: {data.get('zip')}\n" \
                                            f"  Latitude: {data.get('lat')}\n" \
                                            f"  Longitude: {data.get('lon')}\n" \
                                            f"  Fuseau Horaire: {data.get('timezone')}\n" \
                                            f"  ISP: {data.get('isp')}\n" \
                                            f"  Organisation: {data.get('org')}\n" \
                                            f"  AS: {data.get('as')}\n" \
                                            f"  IP: {data.get('query')}\n"
        else:
            results_dict['ipapi_summary'] = f"--- IP-API.COM (Résumé Géolocalisation) ---\n" \
                                            f"  Statut: {data.get('status')}\n" \
                                            f"  Message: {data.get('message', 'N/A')}\n"

    except requests.exceptions.RequestException as e:
        results_dict['ipapi_summary'] = f"--- IP-API.COM (Résumé Géolocalisation) ---\nErreur: {e}\n"
    except Exception as e:
        results_dict['ipapi_summary'] = f"--- IP-API.COM (Résumé Géolocalisation) ---\nErreur inattendue: {e}\n"

def fetch_abuseipdb(target, api_key, results_dict, req_session=None):
    if not api_key: # Check for empty string
        results_dict['abuseipdb'] = "--- ABUSEIPDB.COM ---\nClé API non configurée.\n"
        return
    active_session = req_session or session
    try:
        headers = {'Key': api_key, 'Accept': 'application/json'}
        params = {'ipAddress': target, 'maxAgeInDays': '90'}
        response = active_session.get("https://api.abuseipdb.com/api/v2/check", headers=headers, params=params, timeout=10)
        response.raise_for_status()
        results_dict['abuseipdb'] = f"--- ABUSEIPDB.COM ---\n{json.dumps(response.json(), indent=2)}\n"
    except requests.exceptions.RequestException as e:
        results_dict['abuseipdb'] = f"--- ABUSEIPDB.COM ---\nErreur: {e}\n"

def fetch_shodan(target, api_key, results_dict, req_session=None):
    if not api_key: # Check for empty string
        results_dict['shodan'] = "--- SHODAN.IO ---\nClé API non configurée.\n"
        return
    active_session = req_session or session
    try:
        response = active_session.get(f"https://api.shodan.io/shodan/host/{target}?key={api_key}", timeout=10)
        response.raise_for_status()
        results_dict['shodan'] = f"--- SHODAN.IO ---\n{json.dumps(response.json(), indent=2)}\n"
    except requests.exceptions.RequestException as e:
        results_dict['shodan'] = f"--- SHODAN.IO ---\nErreur: {e}\n"

def run(target, session_dir, geo_flag=False, req_session=None):
    active_session = req_session or session
    if active_session is None:
        raise Exception("La session de requêtes n'a pas été initialisée.")

    shodan_api_key = utils.get_api_key('shodan')
    abuseipdb_api_key = utils.get_api_key('abuseipdb')
    
    results = {}
    threads = []

    # Créer et lancer les threads pour chaque appel API
    tasks = [
        (fetch_ipinfo, (target, results, active_session)),
        (fetch_ipapi, (target, results, active_session)),
        (fetch_abuseipdb, (target, abuseipdb_api_key, results, active_session)),
        (fetch_shodan, (target, shodan_api_key, results, active_session))
    ]

    for func, args in tasks:
        thread = threading.Thread(target=func, args=args, daemon=True)
        threads.append(thread)
        thread.start()

    # Attendre que tous les threads soient terminés
    for thread in threads:
        thread.join()

    # Assembler les résultats dans l'ordre souhaité
    final_results = (
        results.get('ipapi_summary', '') + # Prioritize summary if available
        results.get('ipinfo', '') +
        results.get('abuseipdb', '') +
        results.get('shodan', '')
    )

    output_path = os.path.join(session_dir, 'osint.txt')
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(final_results)

    # Sauvegarder les données brutes de géolocalisation pour les rapports si geo_flag est activé
    if geo_flag and results.get('ipapi_raw'):
        geo_json_path = os.path.join(session_dir, 'geo_results.json')
        with open(geo_json_path, 'w', encoding='utf-8') as f:
            json.dump(results['ipapi_raw'], f, indent=2)
        utils.log_message('+', f"Données brutes de géolocalisation enregistrées dans {geo_json_path}")


    if geo_flag and results.get('ipapi_summary'):
        print(f"[+] Géolocalisation pour la cible: \n{results.get('ipapi_summary')}")
    else:
        print(f"[+] Résultats OSINT enregistrés dans {output_path}")
