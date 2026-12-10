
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

import hashlib
from PIL import Image
import base64
from . import utils

# --- Fonctions de Hachage ---

def hash_string(data, algo='sha256'):
    """
    Hache une chaîne de caractères avec l'algorithme spécifié.
    """
    hasher = hashlib.new(algo)
    hasher.update(data.encode('utf-8'))
    return hasher.hexdigest()

# --- Fonctions de Stéganographie LSB (Optimisées) ---

def _data_to_binary(data):
    """Convertit des données (bytes) en une chaîne binaire."""
    return ''.join(format(byte, '08b') for byte in data)

def _hide_data_in_image(image, secret_data):
    """
    Cache les données binaires dans les pixels de l'image.
    Le format est : [longueur_données_en_binaire:32 bits][données_en_binaire]
    Retourne un nouvel objet Image avec les données cachées.
    """
    # Le préfixe contient la longueur des données secrètes, encodée sur 32 bits.
    # Cela nous permettra de savoir exactement combien de bits lire lors du décodage.
    data_length_prefix = format(len(secret_data), '032b')
    binary_secret_data = data_length_prefix + _data_to_binary(secret_data)
    
    data_len_total = len(binary_secret_data)
    
    image_capacity = image.width * image.height * 3
    if data_len_total > image_capacity:
        raise ValueError("Erreur : L'image est trop petite pour contenir le fichier secret.")

    new_image = image.copy()
    pixels = new_image.load()
    
    data_index = 0
    for y in range(image.height):
        for x in range(image.width):
            r, g, b = pixels[x, y]
            
            if data_index < data_len_total:
                r = (r & 0xFE) | int(binary_secret_data[data_index])
                data_index += 1
            if data_index < data_len_total:
                g = (g & 0xFE) | int(binary_secret_data[data_index])
                data_index += 1
            if data_index < data_len_total:
                b = (b & 0xFE) | int(binary_secret_data[data_index])
                data_index += 1
            
            pixels[x, y] = (r, g, b)
            
            if data_index >= data_len_total:
                return new_image
    return new_image

def _reveal_data_from_image(image):
    """
    Extrait les données binaires cachées en lisant d'abord l'en-tête 32 bits de longueur,
    puis uniquement le nombre de bits nécessaires (sans parcourir toute l'image).
    """
    pixels = image.load()
    width, height = image.size
    max_bits = width * height * 3
    if max_bits < 32:
        return b''

    bit_buffer = 0
    bit_count = 0
    header_bytes = bytearray()
    revealed_data = bytearray()
    expected_len = None

    for y in range(height):
        for x in range(width):
            for channel in pixels[x, y][:3]:
                bit_buffer = (bit_buffer << 1) | (channel & 1)
                bit_count += 1
                if bit_count == 8:
                    if expected_len is None:
                        header_bytes.append(bit_buffer)
                        if len(header_bytes) == 4:
                            expected_len = int.from_bytes(header_bytes, 'big')
                            if expected_len == 0 or (32 + expected_len * 8) > max_bits:
                                return b''
                    else:
                        revealed_data.append(bit_buffer)
                        if len(revealed_data) == expected_len:
                            return bytes(revealed_data)
                    bit_buffer = 0
                    bit_count = 0

    return b''

def stegano_hide_file(image_path, file_to_hide_path, output_image_path):
    """
    Fonction principale pour cacher un fichier dans une image.
    """
    utils.log_message('*', f"Tentative de cacher '{file_to_hide_path}' dans '{image_path}'...")
    try:
        with Image.open(image_path, 'r') as image:
            utils.log_message('*', f"Image '{image_path}' chargée. Dimensions: {image.size}")
            image = image.convert("RGB")
            with open(file_to_hide_path, 'rb') as f:
                secret_data = f.read()
            utils.log_message('*', f"Fichier secret '{file_to_hide_path}' lu. Taille: {len(secret_data)} bytes.")
            
            new_image = _hide_data_in_image(image, secret_data)
            new_image.save(output_image_path, 'PNG')
            utils.log_message('+', f"Fichier '{file_to_hide_path}' caché avec succès dans '{output_image_path}'.")
            return f"Succès : Fichier '{file_to_hide_path}' caché dans '{output_image_path}'."
    except FileNotFoundError as e:
        utils.log_message('-', f"Erreur (FileNotFound) : {e.filename}")
        return f"Erreur : Fichier non trouvé - {e.filename}"
    except ValueError as e:
        utils.log_message('-', f"Erreur (ValueError) : {e}")
        return f"Erreur : {e}"
    except Exception as e:
        utils.log_message('-', f"Une erreur inattendue est survenue lors du masquage : {e}")
        return f"Une erreur inattendue est survenue : {e}"

def stegano_reveal_file(image_path, output_file_path):
    """
    Fonction principale pour révéler un fichier caché dans une image.
    """
    utils.log_message('*', f"Tentative de révéler les données de '{image_path}'...")
    try:
        with Image.open(image_path, 'r') as image:
            utils.log_message('*', f"Image '{image_path}' chargée pour révélation. Dimensions: {image.size}")
            image = image.convert("RGB")
            revealed_data = _reveal_data_from_image(image)
            
            if not revealed_data:
                utils.log_message('!', "Aucune donnée cachée trouvée dans l'image.")
                return "Aucune donnée cachée trouvée."

            with open(output_file_path, 'wb') as f:
                f.write(revealed_data)
            utils.log_message('+', f"Données extraites avec succès et sauvegardées dans '{output_file_path}'. Taille: {len(revealed_data)} bytes.")
            return f"Succès : Données extraites et sauvegardées dans '{output_file_path}'."
    except FileNotFoundError:
        utils.log_message('-', f"Erreur (FileNotFound) : L'image '{image_path}' n'a pas été trouvée.")
        return f"Erreur : L'image '{image_path}' n'a pas été trouvée."
    except Exception as e:
        utils.log_message('-', f"Une erreur inattendue est survenue lors de la révélation : {e}")
        return f"Une erreur inattendue est survenue : {e}"

# --- Fonctions d'Encodage ---

def encode_base64(data):
    """Encode des données en Base64."""
    return base64.b64encode(data.encode('utf-8')).decode('utf-8')

def decode_base64(encoded_data):
    """Décode des données depuis Base64."""
    return base64.b64decode(encoded_data.encode('utf-8')).decode('utf-8')
