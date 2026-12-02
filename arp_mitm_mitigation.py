
#!/usr/bin/env python3
"""
Detecção e mitigação de ataques ARP Spoofing em ambientes Mininet
com Open vSwitch, utilizando captura de pacotes ARP com Scapy.

O mecanismo identifica conflitos entre associações IP-MAC e avalia
o volume de pacotes ARP em intervalos definidos. Quando uma anomalia
é identificada, regras OpenFlow podem ser instaladas no switch para
descartar o tráfego suspeito.

Execução:
    sudo python3 arp_mitm_mitigation.py --switch s1 --interval 2 --dry-run
    sudo python3 arp_mitm_mitigation.py --switch s1 --interval 2

Dependência:
    Scapy

O script deve ser executado no terminal do sistema, fora dos
terminais dos hosts Mininet.
"""

import argparse
import csv
import os
import queue
import subprocess
import sys
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime

try:
    from scapy.all import AsyncSniffer, ARP
except ImportError:
    print("ERRO: biblioteca 'scapy' nao encontrada.")
    print("Instale com: sudo pip install scapy --break-system-packages")
    sys.exit(1)


THRESHOLD_LOW = 3
THRESHOLD_MEDIUM = 8
THRESHOLD_CRITICAL = 15

FLOOD_DEDUPE_WINDOW = 0.05

CSV_FIELDS = [
    "timestamp_iso", "switch", "ip", "severity",
    "latency_ms", "mitigation_ms", "total_ms", "action", "dry_run",
]

EVENT_QUEUE = queue.Queue()

INSTALLED_FLOWS = set()
_NEW_FLOW_INSTALLED = False


def log(msg: str) -> None:
    ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    print(f"[{ts}] {msg}", flush=True)


def init_csv_log(path: str) -> None:
    """Cria o arquivo CSV com cabeçalho, caso ainda não exista."""
    if not os.path.exists(path):
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
            writer.writeheader()


def log_detection_csv(
    path: str,
    ip: str,
    switch: str,
    severity: str,
    latency_ms: float | None,
    action: str,
    dry_run: bool,
    mitigation_ms: float | None = None,
) -> None:
    """Registra eventos de detecção e mitigação em CSV."""
    total_ms = (
        latency_ms + mitigation_ms
        if latency_ms is not None and mitigation_ms is not None
        else None
    )

    with open(path, "a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        writer.writerow({
            "timestamp_iso": datetime.now().isoformat(timespec="milliseconds"),
            "switch": switch,
            "ip": ip,
            "severity": severity,
            "latency_ms": f"{latency_ms:.1f}" if latency_ms is not None else "",
            "mitigation_ms": f"{mitigation_ms:.1f}" if mitigation_ms is not None else "",
            "total_ms": f"{total_ms:.1f}" if total_ms is not None else "",
            "action": action,
            "dry_run": dry_run,
        })


def run_cmd(cmd: list) -> str:
    """Executa um comando do sistema e retorna sua saída."""
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=5,
        )

        if result.returncode != 0 and result.stderr.strip():
            log(f"AVISO ao rodar '{' '.join(cmd)}': {result.stderr.strip()}")

        return result.stdout

    except FileNotFoundError:
        log(f"ERRO: comando '{cmd[0]}' nao encontrado.")
        sys.exit(1)

    except subprocess.TimeoutExpired:
        log(f"AVISO: comando '{' '.join(cmd)}' expirou (timeout).")
        return ""


def get_switch_ports(switch: str) -> list:
    """Obtém as interfaces associadas ao switch Open vSwitch."""
    raw = run_cmd(["ovs-vsctl", "list-ports", switch])
    return [p.strip() for p in raw.splitlines() if p.strip()]


def make_arp_callback(iface: str):
    """Cria o callback responsável por armazenar pacotes ARP capturados."""
    def _callback(pkt):
        if pkt.haslayer(ARP):
            arp_layer = pkt[ARP]

            EVENT_QUEUE.put({
                "ts": time.time(),
                "iface": iface,
                "src_ip": arp_layer.psrc,
                "src_mac": arp_layer.hwsrc,
                "op": arp_layer.op,
            })

    return _callback


def start_sniffers(ports: list) -> list:
    """Inicia a captura de pacotes ARP nas interfaces do switch."""
    sniffers = []

    for iface in ports:
        sniffer = AsyncSniffer(
            iface=iface,
            filter="arp",
            prn=make_arp_callback(iface),
            store=False,
        )

        sniffer.start()
        sniffers.append(sniffer)
        log(f"Capturando ARP na interface {iface}...")

    return sniffers


def drain_events() -> list:
    """Recupera os eventos armazenados na fila de captura."""
    events = []

    while True:
        try:
            events.append(EVENT_QUEUE.get_nowait())
        except queue.Empty:
            break

    return events


def dedupe_flooded_events(events: list) -> list:
    """Remove cópias de pacotes ARP capturadas em portas diferentes."""
    last_seen = {}
    deduped = []

    for ev in sorted(events, key=lambda e: e["ts"]):
        key = (ev["src_ip"], ev["src_mac"].lower(), ev["op"])
        prev_ts = last_seen.get(key)

        if prev_ts is not None and (ev["ts"] - prev_ts) < FLOOD_DEDUPE_WINDOW:
            continue

        last_seen[key] = ev["ts"]
        deduped.append(ev)

    return deduped


def extract(events: list):
    """Extrai contagens, associações IP-MAC e portas observadas."""
    counts = defaultdict(int)
    bindings = defaultdict(set)
    ip_ports = defaultdict(set)

    for ev in dedupe_flooded_events(events):
        counts[ev["src_ip"]] += 1

    for ev in events:
        ip = ev["src_ip"]
        bindings[ip].add(ev["src_mac"].lower())
        ip_ports[ip].add(ev["iface"])

    return counts, bindings, ip_ports


@dataclass
class AnalyzerState:
    known_mac: dict = field(default_factory=dict)
    known_port: dict = field(default_factory=dict)
    history: dict = field(default_factory=lambda: defaultdict(lambda: deque(maxlen=20)))


def first_suspicious_timestamp(
    events: list,
    ip: str,
    trusted_mac: str,
    trusted_port: str,
) -> float | None:
    """Obtém o instante do primeiro pacote com associação IP-MAC divergente."""
    suspicious_ts = [
        ev["ts"]
        for ev in events
        if ev["src_ip"] == ip
        and (
            ev["src_mac"].lower() != trusted_mac
            or (trusted_port is not None and ev["iface"] != trusted_port)
        )
    ]

    return min(suspicious_ts) if suspicious_ts else None


def analyze(
    state: AnalyzerState,
    counts: dict,
    bindings: dict,
    ip_ports: dict,
    events: list,
) -> tuple:
    """Analisa volume ARP e conflitos de associação IP-MAC."""
    alerts = {}
    latencies = {}
    now = time.time()

    for ip, total in counts.items():
        state.history[ip].append(total)

        if total >= THRESHOLD_CRITICAL:
            alerts[ip] = "critical"
        elif total >= THRESHOLD_MEDIUM:
            alerts[ip] = "medium"
        elif total >= THRESHOLD_LOW:
            alerts[ip] = "low"

    for ip, macs in bindings.items():
        if ip not in state.known_mac:
            if len(macs) == 1:
                state.known_mac[ip] = next(iter(macs))
            continue

        trusted_mac = state.known_mac[ip]

        if trusted_mac not in macs or len(macs) > 1:
            alerts[ip] = "spoofing_mac"

            first_ts = first_suspicious_timestamp(
                events,
                ip,
                trusted_mac,
                state.known_port.get(ip),
            )

            if first_ts is not None:
                latencies[ip] = (now - first_ts) * 1000.0

    return alerts, latencies


def install_flow_once(switch: str, flow_spec: str) -> bool:
    """Instala uma regra OpenFlow apenas uma vez por processo."""
    global _NEW_FLOW_INSTALLED

    key = (switch, flow_spec)

    if key in INSTALLED_FLOWS:
        return False

    try:
        result = subprocess.run(
            ["ovs-ofctl", "add-flow", switch, flow_spec],
            capture_output=True,
            text=True,
            timeout=5,
        )

        if result.returncode != 0:
            log(f"ERRO ao instalar regra: {result.stderr.strip()}")
            return False

        INSTALLED_FLOWS.add(key)
        _NEW_FLOW_INSTALLED = True

        log(f"Regra instalada: {flow_spec}")
        return True

    except subprocess.TimeoutExpired:
        log("ERRO: timeout ao instalar regra OpenFlow.")
        return False


def block_port(switch: str, port: str, dry_run: bool) -> None:
    if dry_run:
        log(f"[DRY-RUN] Bloquearia a porta {port} no switch {switch}.")
        return

    if install_flow_once(
        switch,
        f"in_port={port},priority=65535,actions=drop",
    ):
        log(f"Porta {port} bloqueada no switch {switch}.")


def block_switch_for_ip(switch: str, ip: str, dry_run: bool) -> None:
    if dry_run:
        log(f"[DRY-RUN] Bloquearia todo trafego ARP relacionado a {ip}.")
        return

    if install_flow_once(
        switch,
        f"arp,nw_src={ip},priority=65535,actions=drop",
    ):
        log(f"Trafego ARP de {ip} bloqueado no switch {switch}.")


def block_mac_for_ip(
    switch: str,
    ip: str,
    impostor_mac: str,
    dry_run: bool,
) -> None:
    if dry_run:
        log(
            f"[DRY-RUN] Bloquearia o MAC {impostor_mac} "
            f"forjando o IP {ip}."
        )
        return

    if install_flow_once(
        switch,
        f"arp,nw_src={ip},dl_src={impostor_mac},priority=65535,actions=drop",
    ):
        log(f"MAC impostor {impostor_mac} bloqueado para o IP {ip}.")


def decision_maker(
    switch: str,
    ip: str,
    severity: str,
    ip_ports: dict,
    bindings: dict,
    state: AnalyzerState,
    dry_run: bool,
    latency_ms: float | None = None,
    csv_path: str | None = None,
) -> None:
    global _NEW_FLOW_INSTALLED

    latency_str = (
        f" | Tempo de deteccao: {latency_ms:.1f} ms"
        if latency_ms is not None
        else ""
    )

    _NEW_FLOW_INSTALLED = False
    action_taken = "none"
    t_alert = time.perf_counter()

    if severity == "spoofing_port":
        trusted_port = state.known_port.get(ip)
        suspicious_ports = [
            p for p in ip_ports.get(ip, [])
            if p != trusted_port
        ]

        log(
            f"ALERTA CRITICO: IP {ip} anunciado pela porta "
            f"{suspicious_ports}.{latency_str}"
        )

        for port in suspicious_ports:
            block_port(switch, port, dry_run)

        action_taken = f"block_port:{','.join(suspicious_ports)}"

    elif severity == "spoofing_mac":
        trusted_mac = state.known_mac.get(ip)
        observed_macs = bindings.get(ip, set())

        impostor_macs = [
            mac for mac in observed_macs
            if mac != trusted_mac
        ]

        log(
            f"ALERTA CRITICO: conflito IP-MAC para {ip} "
            f"(MAC confiavel: {trusted_mac}, "
            f"MACs observados: {sorted(observed_macs)}).{latency_str}"
        )

        if impostor_macs:
            for mac in impostor_macs:
                block_mac_for_ip(switch, ip, mac, dry_run)

            action_taken = f"block_mac:{','.join(impostor_macs)}"

        else:
            log("Nao foi possivel identificar o MAC impostor; aplicando bloqueio por IP.")
            block_switch_for_ip(switch, ip, dry_run)
            action_taken = "block_ip_fallback"

    elif severity == "critical":
        log(f"Severidade CRITICAL para {ip}: volume elevado de pacotes ARP.{latency_str}")
        block_switch_for_ip(switch, ip, dry_run)
        action_taken = "block_ip_volume"

    elif severity == "medium":
        log(f"Severidade MEDIUM para {ip}: bloqueio de porta solicitado.{latency_str}")
        port = state.known_port.get(ip)

        if port:
            block_port(switch, port, dry_run)
            action_taken = f"block_port:{port}"
        else:
            block_switch_for_ip(switch, ip, dry_run)
            action_taken = "block_ip_fallback"

    else:
        log(f"Severidade LOW para {ip}: apenas monitorando.")
        action_taken = "monitor_only"

    mitigation_ms = None

    if not dry_run and action_taken not in ("none", "monitor_only"):
        if _NEW_FLOW_INSTALLED:
            mitigation_ms = (time.perf_counter() - t_alert) * 1000.0
            log(f"Tempo de mitigacao: {mitigation_ms:.1f} ms")
        else:
            action_taken = "already_blocked"

    if csv_path:
        log_detection_csv(
            csv_path,
            ip,
            switch,
            severity,
            latency_ms,
            action_taken,
            dry_run,
            mitigation_ms=mitigation_ms,
        )


def main():
    parser = argparse.ArgumentParser(
        description="Deteccao e mitigacao de ARP spoofing em Mininet e Open vSwitch."
    )

    parser.add_argument(
        "--switch",
        default="s1",
        help="Nome do switch OVS (padrao: s1)",
    )

    parser.add_argument(
        "--interval",
        type=float,
        default=2.0,
        help="Intervalo de analise em segundos (padrao: 2)",
    )

    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Detecta e registra eventos sem instalar regras de bloqueio",
    )

    parser.add_argument(
        "--csv-log",
        default="deteccoes.csv",
        help="Caminho do arquivo CSV de registros",
    )

    args = parser.parse_args()

    init_csv_log(args.csv_log)
    log(f"Registrando deteccoes em: {os.path.abspath(args.csv_log)}")

    ports = get_switch_ports(args.switch)

    if not ports:
        log(
            f"ERRO: nenhuma porta encontrada para o switch '{args.switch}'. "
            "Verifique com 'sudo ovs-vsctl show'."
        )
        sys.exit(1)

    log(f"Portas detectadas no switch '{args.switch}': {ports}")
    log(
        f"Limiares: LOW>={THRESHOLD_LOW} "
        f"MEDIUM>={THRESHOLD_MEDIUM} "
        f"CRITICAL>={THRESHOLD_CRITICAL} "
        f"dry_run={args.dry_run}"
    )

    sniffers = start_sniffers(ports)
    state = AnalyzerState()
    already_blocked = set()

    try:
        while True:
            time.sleep(args.interval)

            events = drain_events()
            counts, bindings, ip_ports = extract(events)

            alerts, latencies = analyze(
                state,
                counts,
                bindings,
                ip_ports,
                events,
            )

            if not alerts:
                log("Nenhuma anomalia detectada neste ciclo.")

            for ip, severity in alerts.items():
                if ip in already_blocked and severity not in (
                    "spoofing_port",
                    "spoofing_mac",
                ):
                    continue

                decision_maker(
                    args.switch,
                    ip,
                    severity,
                    ip_ports,
                    bindings,
                    state,
                    args.dry_run,
                    latency_ms=latencies.get(ip),
                    csv_path=args.csv_log,
                )

                if severity != "low" and not args.dry_run:
                    already_blocked.add(ip)

    except KeyboardInterrupt:
        log("Encerrando (Ctrl+C)...")

    finally:
        for sniffer in sniffers:
            sniffer.stop()

        log("Sniffers finalizados.")


if __name__ == "__main__":
    main()
