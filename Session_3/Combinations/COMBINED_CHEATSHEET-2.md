# Gecombineerde opgaven — koppel-cheatsheet

Kernidee: een combo = tool A -> **tussenoutput** -> tool B -> flag.
Vraag jezelf bij elke stap: *"Wat heb ik nu (pcap? token? endpoint? cert? dump?)
en welke tool eet dat, en wát geeft die tool terug dat de volgende stap voedt?"*

## 1. Herken-tabel: wat zie ik -> welke tool -> wat komt eruit (voor de volgende stap)

| Wat je ziet / krijgt | Tool | Tussenoutput die je kunt doorgeven |
|---|---|---|
| `.pcap` met WPA2 4-way handshake + wordlist | `wpa_crack.py` | **passphrase**, **TK**, ontsleutelde HTTP/TCP-stream -> kan een SSH/TLS-sessie bevatten |
| `.pcap` met SSH + zwakke/korte DH | `ssh_dh_crack.py` | **K**, sessiesleutels, ontsleuteld kanaal -> commando-output, bestanden |
| `.pcap` met TLS_RSA + zwakke cert-sleutel | `tls_rsa_decrypt.py` | **p,q,d**, premaster, ontsleutelde HTTP -> cookies, creds, volgende hint |
| TLS-poort met heartbeat-extensie | `heartbleed_full.py` | **gelekt geheugen** -> private keys, sessie-cookies, tokens, wachtwoorden |
| Zoek-API `?q=` die JSON teruggeeft | `sqli_search.py` | **DB-dump** -> user-tabel, hashes, JWT-secret, wachtwoorden, flag |
| Token `header.blob.tag` (JWT-achtig) | `vault_keeper.py` | **admin-token** -> toegang tot /admin of een volgende endpoint |
| DSA-handtekeningen (r,s) | `dsa_solve.py` | **private key x** -> onderteken je eigen bericht/token |
| RSA `n,e,c` (klein n / Wiener / common modulus / broadcast) | je RSA-solvers | **plaintext / d** -> wachtwoord, sleutel, volgende input |
| ElGamal (p,g,y,cipher) | `elgamal_solve.py` | **plaintext / x** |
| Zelfgemaakte omkeerbare hash + digest | `reversible_hash.py` | **preimage** -> wachtwoord, sleutel |
| Twee ciphertexts, zelfde keystream | `two_time_pad.py` | **keystream + beide plaintexts** |
| Firewall/gesloten poort, "knock" | `portknock.py` | **open dienst** -> nu pas bereikbaar voor de volgende aanval |

## 2. Veelvoorkomende ketens (zo combineren ze)

1. **Recon -> toegang -> extractie**
   port knock / SQLi onthult een endpoint of credentials -> val dié dienst aan.
   - vb: `portknock` opent een poort -> daarop draait een `sqli_search`- of `heartbleed`-doelwit.

2. **Lek -> sleutel -> ontsleutel**
   `heartbleed_full --dump` lekt een **RSA private key** of **sessie-cookie**.
   - private key -> `tls_rsa_decrypt sessie.pcap --key leaked.pem` om een opgenomen sessie te ontsleutelen.
   - cookie/token -> direct inloggen / `vault_keeper` om 'm te upgraden.

3. **Crack -> ontsleutel -> volgende artefact**
   `wpa_crack` -> ontsleutelde stream bevat een **SSH- of TLS-sessie** -> `ssh_dh_crack` / `tls_rsa_decrypt` -> flag.
   (Pcaps kunnen meerdere protocollen bevatten: kijk altijd of de ontsleutelde data zelf weer versleuteld verkeer is.)

4. **SQLi -> creds -> login/forge**
   `sqli_search` dumpt een **user-tabel** of een **JWT-secret**.
   - hash -> `reversible_hash` of wordlist -> wachtwoord.
   - JWT-secret -> `vault_keeper` om een admin-token te maken.

5. **Hergebruik tussen opgaven**
   Een wachtwoord uit opgave A werkt in opgave B (zelfde wordlist, hergebruikte sleutel/nonce).

## 2b. HTTPS + RSA — de twee vormen (beslisboom)

Dit is de meest waarschijnlijke crypto-combo. Vraag: **is de cert-sleutel zwak, of moet ik de sleutel ergens anders vandaan halen?**

- **Vorm A — zwakke cert-sleutel (1 stap):** pcap met TLS + kleine/zwakke RSA-sleutel.
  `python3 tls_rsa_decrypt.py sessie.pcap`
  -> haalt n,e uit het cert, factoriseert (Fermat/rho/p-1), ontsleutelt de sessie -> flag.

- **Vorm B — Heartbleed -> private key -> TLS ontsleutelen (keten):** pcap met TLS + een *normale* sleutel die je niet kunt kraken, MAAR een live server met heartbeat (of een gelekt .pem).
  1. `python3 heartbleed_full.py host 443 --dump`  -> uit "INTERESSANTE GEHEIMEN" komt een `-----BEGIN ... PRIVATE KEY-----`; zet dat in `leaked.pem`.
  2. `python3 tls_rsa_decrypt.py sessie.pcap --key leaked.pem`   (of `--nd "n,d"`)

- **Pure RSA (geen TLS):** één versleuteld bericht met `n,e,c` dat je via HTTPS kreeg -> dat is géén sessie maar RSA zelf -> `rsa_solve.py` (Wiener / klein n / common modulus / Hastad broadcast).

BELANGRIJK: Vorm B werkt alleen bij **TLS_RSA** (geen forward secrecy). Zie je **ECDHE** in de handshake (een ServerKeyExchange-bericht), dan helpt de private key NIET om terug te ontsleutelen -- dat is het punt van forward secrecy.

## 2c. WiFi/SSH/TLS in één pcap — kijk of de output weer verkeer is
`wpa_crack --dump` ontsleutelt het wifi-verkeer; dáárin kan weer een **SSH-** of **TLS-sessie** zitten.
Pak die bytes, zet ze als los pcap/stream, en gooi ze door `ssh_dh_crack` / `tls_rsa_decrypt`.
Regel: na elke ontsleuteling even kijken of je *weer* versleuteld verkeer in handen hebt.
   Probeer gevonden wachtwoorden/sleutels altijd ook op het volgende doelwit.

## 3. Checklist als je vastzit op een combo

- [ ] Wat is het *ruwe artefact* precies? (pcap / token / endpoint / cert / hash / ciphertext)
- [ ] Welke tool hoort daarbij? (zie tabel)
- [ ] Draai die tool met **-v / --dump** en lees ALLE tussenoutput, niet alleen "FLAG: ...".
- [ ] Is de output zelf weer een artefact? (sleutel, cookie, stream, dump) -> terug naar stap 1 met dat nieuwe artefact.
- [ ] Geen directe flag? Zoek in de output naar: `cns{`, wachtwoorden, `BEGIN ... PRIVATE KEY`, `Authorization:`, `password=`, `eyJ...` (JWT), base64-blobs.
- [ ] Probeer gevonden geheimen ook op de ándere doelwitten (hergebruik).

## 4. Draai alles makkelijk vindbaar
Zet alle scripts in één map met deze cheatsheet erbij. Snelle greep:
`two_time_pad.py  dsa_solve.py  reversible_hash.py  vault_keeper.py  wpa_crack.py
 ssh_dh_crack.py  tls_rsa_decrypt.py  heartbleed_full.py  sqli_search.py  portknock.py`
plus je bestaande `rsa_solve.py / elgamal_solve.py / keydir_solve.py` en de `solutions/`-gidsen.
