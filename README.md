# Test

## Packet Sniffer (Python)

Ein robuster Paket-Sniffer für Linux (Layer 2 über `AF_PACKET`) mit optionaler Terminal-Benutzeroberfläche.

### Features

- Ethernet + IPv4 Parsing
- TCP / UDP / ICMP Detailausgabe
- Fehlerprüfung für zu kurze/inkonsistente Header
- Optionaler UI-Modus (`--ui`) mit Live-Übersicht

### Start

```bash
sudo python3 sniffer.py -i eth0
```

### UI-Modus

```bash
sudo python3 sniffer.py -i eth0 --ui
```

### Optionen

- `-i, --interface`: Interface (optional)
- `-n, --count`: Anzahl Pakete (0 = unbegrenzt)
- `--ui`: Einfache Terminal-Benutzeroberfläche

Beispiel (10 Pakete):

```bash
sudo python3 sniffer.py -i eth0 -n 10
```
