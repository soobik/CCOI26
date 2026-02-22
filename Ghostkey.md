# Writeup — Crypto “Ghostkey” (AES-CBC / CCOI26)
Writeup by Bruno @SOOBIK

## Contexte énoncé

Une transmission chiffrée a été interceptée pendant la **CyberCup Océan Indien**.  
Les analystes identifient : **AES en mode CBC**.  
La **clé** est “directement liée à l’identité” d’une personne connectée à la compétition, et une piste interne pointe vers **Athern** (partenaire infrastructure).  
L’**IV** proviendrait d’une dérivation (hash) de la clé, sans détails exacts.

Objectif : retrouver le flag au format `CCOI26{...}`.

---

## Fichiers

- `Goshtkey.txt` : ciphertext en hexadécimal.
Contenu : f9d4eb5e5624e806367ff34eb6985e0c773b11c1331065c365b4dbf13d7bf600245edd792dd53228c8d589d3c1c676da
---

## Étape 1 — Vérifier le format du ciphertext (taille / blocs)

AES a un **bloc de 16 octets**. En CBC, le ciphertext est multiple de 16.

### PoC (Python) — taille et découpage en blocs

> Dépendances : `pip install pycryptodome`

```python
import binascii

ct_hex = open("Goshtkey.txt", "r", encoding="utf-8").read().strip()
ct = binascii.unhexlify(ct_hex)

print("hex chars:", len(ct_hex))
print("bytes    :", len(ct))
print("blocks   :", len(ct) // 16)
```

**Résultat attendu :**
- `hex chars: 96`
- `bytes: 48`
- `blocks: 3`

 On a donc **3 blocs AES** : `C1 | C2 | C3`.

---

## Étape 2 — Exploiter une propriété CBC (l’IV n’affecte que le 1er bloc)

En CBC :

- `P1 = Dk(C1) XOR IV`
- `P2 = Dk(C2) XOR C1`
- `P3 = Dk(C3) XOR C2`

 **Conséquence majeure** : si on devine la bonne clé `k`, on peut obtenir **P2 et P3 sans connaître l’IV**.

---

## Étape 3 — OSINT : trouver une “identité” liée à Athern

L’énoncé indique :
- Athern est lié à l’événement (partenaire infra),
- la clé est une **identité**.

Sans hint, une approche standard consiste à récupérer une identité **publique** associée à Athern, par exemple via les pages légales du site (souvent : directeur de publication / président).

### PoC (CLI) — extraire un nom depuis les mentions légales

```bash
curl -s https://athern.fr/pages/legal/mentions-legales.html | grep -i "Directeur de la publication"
```

**Exemple de ligne trouvée :**
> `Le Directeur de la publication est Monsieur Antoine JOUARY (Président).`

On obtient donc une identité candidate : **`Antoine JOUARY`**.

---

## Étape 4 — “Une identité” comme clé AES : comment l’adapter à 16 octets ?

AES accepte des clés de **16/24/32 octets** (AES-128/192/256).  
Si la clé est “littéralement” l’identité (cas fréquent en CTF), il faut choisir une règle simple de conversion string → bytes.

Ici, on prend :
- encodage **UTF‑8**,
- puis **padding NUL (`\x00`)** jusqu’à 16 octets (AES‑128),
- (ou troncature si plus long).

### PoC (Python) — longueur et padding

```python
identity = "Antoine JOUARY"
key = identity.encode("utf-8")

print("len(identity) =", len(identity))  # en caractères
print("len(key)      =", len(key))       # en octets
print("key(bytes)    =", key)

key16 = key.ljust(16, b"\x00")[:16]
print("AES-128 key16 =", key16)
print("hex           =", key16.hex())
```

Pour `Antoine JOUARY` :
- longueur en octets = **14**
- clé AES-128 = **14 + 2 octets NUL** : `b"Antoine JOUARY\x00\x00"`

---

## Étape 5 — Valider la clé *sans* IV en déchiffrant P2 et P3

On applique la formule CBC pour `P2` et `P3`, indépendante de l’IV.

### PoC (Python) — déchiffrer P2/P3 sans IV

```python
import binascii
from Crypto.Cipher import AES

def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))

ct = binascii.unhexlify(open("Goshtkey.txt","r",encoding="utf-8").read().strip())
C1, C2, C3 = ct[:16], ct[16:32], ct[32:48]

identity = "Antoine JOUARY"
key16 = identity.encode().ljust(16, b"\x00")[:16]

aes = AES.new(key16, AES.MODE_ECB)     # ECB uniquement pour calculer Dk(Ci)
P2 = xor(aes.decrypt(C2), C1)
P3 = xor(aes.decrypt(C3), C2)

print("P2 =", P2)
print("P3 =", P3)
print("P2 (ascii) =", P2.decode(errors="replace"))
print("P3 (ascii) =", P3.decode(errors="replace"))
```

**Résultat observable :**
- `P2` ≈ `up Ocean Indien `
- `P3` ≈ `est top}` + padding PKCS#7

 La sortie est **lisible et cohérente**, ce qui valide la clé candidate.

---

## Étape 6 — Reconstituer le flag

On sait que le flag est au format `CCOI26{...}`.

Les blocs 2 et 3 donnent :
- `up Ocean Indien `
- `est top}`

Cela impose naturellement la phrase :
- `...CyberCup Ocean Indien est top}`

Le message complet est alors :
- `CCOI26{La CyberCup Ocean Indien est top}`

 **FLAG : `CCOI26{La CyberCup Ocean Indien est top}`**

---

## Étape 7 (optionnel) — Retrouver l’IV et déchiffrer tout le message

Même si l’énoncé mentionne un IV “issu d’un hash”, on peut **le calculer directement** une fois la clé et `P1` connues.

Depuis CBC :
- `P1 = Dk(C1) XOR IV`
- donc `IV = Dk(C1) XOR P1`

### PoC (Python) — calcul de l’IV + déchiffrement complet

```python
import binascii
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))

ct = binascii.unhexlify(open("Goshtkey.txt","r",encoding="utf-8").read().strip())
C1 = ct[:16]

identity = "Antoine JOUARY"
key16 = identity.encode().ljust(16, b"\x00")[:16]

# P1 attendu (1er bloc du message clair)
P1 = b"CCOI26{La CyberC"  # 16 bytes

aes_ecb = AES.new(key16, AES.MODE_ECB)
IV = xor(aes_ecb.decrypt(C1), P1)
print("IV hex:", IV.hex())

# Déchiffrement complet (CBC)
pt = AES.new(key16, AES.MODE_CBC, IV).decrypt(ct)
pt = unpad(pt, 16)
print(pt.decode())
```

**IV obtenu :**
- `86f9bf558637603f507bfebb70dd1ecf`

**Plaintext complet :**
- `CCOI26{La CyberCup Ocean Indien est top}`

---

## Résumé

1. `Goshtkey.txt` contient 48 octets → **3 blocs AES**.
2. En CBC, l’IV n’impacte que `P1` → on peut valider une clé via `P2/P3`.
3. OSINT sur Athern → identité publique : **Antoine JOUARY**.
4. Clé “littérale” → `b"Antoine JOUARY\x00\x00"` (AES‑128).
5. Déchiffrement `P2/P3` → texte lisible.
6. Reconstruction → **`CCOI26{La CyberCup Ocean Indien est top}`**.
7. (Optionnel) IV calculable via `IV = Dk(C1) XOR P1` → déchiffrement total.

