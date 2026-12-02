
#!/usr/bin/env python3
"""Executa os cenários experimentais de detecção e mitigação de ARP Spoofing."""

import argparse
import csv
import os
import re
import subprocess
import sys
import time


IPERF_RE = re.compile(
    r"([\d.]+)\s*([GMK])bits/sec",
    re.IGNORECASE
)

PIDSTAT_AVG_RE = re.compile(
    r"^Average:\s+\S+\s+\S+\s+(.*)$",
    re.MULTILINE
)

ARP_LINE_RE = re.compile(
    r"^(\d+\.\d+\.\d+\.\d+)\s+\S+\s+([0-9a-fA-F:]{17})",
    re.MULTILINE
)

CSV_FIELDS = [
    "hosts", "controller", "state", "run",
    "throughput_gbps", "cpu_pct", "rss_kb",
]


def parse_iperf_bandwidth_gbps(output: str) -> "float | None":
    matches = IPERF_RE.findall(output)

    if not matches:
        return None

    value, unit = matches[-1]
    value = float(value)

    if unit == "G":
        return value
    if unit == "M":
        return value / 1000.0
    if unit == "K":
        return value / 1_000_000.0

    return None


def parse_pidstat_cpu_mem(output: str) -> "tuple[float | None, float | None]":
    blocks = [m.group(1).split() for m in PIDSTAT_AVG_RE.finditer(output)]
    cpu_pct, rss_kb = None, None

    for fields in blocks:
        if not fields:
            continue

        fields = fields[:-1]
        nums = [f for f in fields if f != "-"]

        try:
            floats = [float(x) for x in nums]
        except ValueError:
            continue

        if len(floats) == 5 and floats[-2] > 1000:
            rss_kb = floats[-2]
        elif len(floats) == 5:
            cpu_pct = floats[-1]

    return cpu_pct, rss_kb


def prepare_legitimate_arp(h1, h2, ip1, ip2, interval):
    log("Preparando os bindings ARP legítimos...")

    h1.cmd("ip neigh flush all")
    h2.cmd("ip neigh flush all")

    h2.cmd(f"ping -c 2 -W 1 {ip1}")
    h1.cmd(f"ping -c 2 -W 1 {ip2}")

    time.sleep(interval + 1)

    log("Preparação dos bindings ARP concluída.")


def write_rows(csv_path: str, rows: list) -> None:
    is_new = not os.path.exists(csv_path)

    with open(csv_path, "a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)

        if is_new:
            writer.writeheader()

        for row in rows:
            writer.writerow(row)


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def build_network(n_hosts: int, controller_mode: str):
    from mininet.net import Mininet
    from mininet.node import OVSBridge, OVSKernelSwitch, RemoteController

    if controller_mode == "none":
        net = Mininet(
            switch=OVSBridge,
            controller=None,
            autoSetMacs=True,
            autoStaticArp=False,
            build=False
        )
        s1 = net.addSwitch("s1", failMode="standalone")
    else:
        net = Mininet(
            switch=OVSKernelSwitch,
            controller=None,
            autoSetMacs=True,
            autoStaticArp=False,
            build=False
        )
        net.addController(
            "c0",
            controller=RemoteController,
            ip="127.0.0.1",
            port=6633
        )
        s1 = net.addSwitch("s1")

    hosts = []

    for i in range(1, n_hosts + 1):
        h = net.addHost(f"h{i}")
        net.addLink(h, s1)
        hosts.append(h)

    net.build()
    net.start()

    if controller_mode == "none":
        subprocess.run(
            ["ovs-ofctl", "del-flows", "s1"],
            capture_output=True
        )
        subprocess.run(
            ["ovs-ofctl", "add-flow", "s1", "priority=0,actions=normal"],
            capture_output=True
        )
        log("Tabela de fluxos do switch s1 limpa e regra NORMAL reinstalada.")

    return net, hosts


def measure_throughput(
    server_host,
    client_host,
    server_ip: str,
    runs: int,
    duration: int
) -> list:
    server_host.cmd("pkill -9 -f 'iperf -s'")
    time.sleep(0.5)

    server_host.cmd("iperf -s > /tmp/iperf_server.log 2>&1 &")
    time.sleep(1.0)

    values = []
    hard_cap = duration + 15

    for i in range(runs):
        out = client_host.cmd(
            f"timeout {hard_cap} iperf -c {server_ip} -t {duration}"
        )

        bw = parse_iperf_bandwidth_gbps(out)

        if bw is not None:
            log(f"  iperf rodada {i + 1}/{runs}: {bw:.1f} Gbits/s")
        else:
            log(f"  iperf rodada {i + 1}/{runs}: FALHA ao interpretar a saída.")
            log("SAÍDA BRUTA DO IPERF:")
            print(out if out else "(saída vazia)", flush=True)

        values.append(bw)

    return values


def start_defense(
    controller_mode: str,
    args,
    dry_run: bool,
    csv_log: str
):
    if controller_mode == "none":
        cmd = [
            args.python,
            args.monitor_script,
            "--switch", "s1",
            "--interval", str(args.interval),
            "--csv-log", csv_log
        ]

        if dry_run:
            cmd.append("--dry-run")

    else:
        cmd = [
            "python3",
            "pox.py",
            "arp_guard",
            f"--dry_run={'True' if dry_run else 'False'}",
            f"--csv={csv_log}",
            "forwarding.l2_learning"
        ]

    log(f"Iniciando defesa: {' '.join(cmd)}")

    log_file = open(
        f"/tmp/defense_{'dry' if dry_run else 'full'}.log",
        "w"
    )

    kwargs = {
        "stdout": log_file,
        "stderr": subprocess.STDOUT
    }

    if controller_mode == "pox":
        kwargs["cwd"] = args.pox_dir

    proc = subprocess.Popen(cmd, **kwargs)

    time.sleep(3.0)

    return proc


def stop_defense(proc) -> None:
    if proc is None:
        return

    proc.terminate()

    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()


def run_pidstat(
    pid: int,
    interval: int = 5,
    count: int = 12
) -> "tuple[float | None, float | None, str]":
    log(f"Rodando pidstat no PID {pid} por {interval * count}s...")

    try:
        result = subprocess.run(
            [
                "pidstat", "-u", "-r",
                "-p", str(pid),
                str(interval), str(count)
            ],
            capture_output=True,
            text=True,
            timeout=interval * count + 15
        )
    except subprocess.TimeoutExpired:
        log("AVISO: pidstat não encerrou dentro do tempo esperado.")
        return None, None, "(pidstat expirou)"

    cpu_pct, rss_kb = parse_pidstat_cpu_mem(result.stdout)

    return cpu_pct, rss_kb, result.stdout


def arp_shows_mac(host, ip: str, expected_mac: str) -> bool:
    out = host.cmd("arp -n")

    for line_ip, line_mac in ARP_LINE_RE.findall(out):
        if line_ip == ip:
            return line_mac.lower() == expected_mac.lower()

    return False


def wait_for_clean_arp(
    h1,
    h2,
    ip1: str,
    ip2: str,
    mac1: str,
    mac2: str,
    timeout: float = 30.0,
    poll_interval: float = 2.0
) -> bool:
    deadline = time.time() + timeout
    attempt = 0

    while time.time() < deadline:
        attempt += 1

        h2.cmd("ip neigh flush all")
        h1.cmd("ip neigh flush all")

        h2.cmd(f"ping -c 2 {ip1}")
        h1.cmd(f"ping -c 2 {ip2}")

        ok1 = arp_shows_mac(h2, ip1, mac1)
        ok2 = arp_shows_mac(h1, ip2, mac2)

        log(
            f"  verificação ARP (tentativa {attempt}): "
            f"h2->{ip1}={'OK' if ok1 else 'ainda errado'}, "
            f"h1->{ip2}={'OK' if ok2 else 'ainda errado'}"
        )

        if ok1 and ok2:
            return True

        time.sleep(poll_interval)

    log(
        "AVISO: cache ARP não confirmou o MAC confiável dentro do timeout. "
        "A medição vai prosseguir, mas o resultado pode estar afetado."
    )

    return False


def run_scenario(args):
    from mininet.net import Mininet  # noqa: F401

    n = args.hosts
    victim1_ip, victim2_ip = "10.0.0.1", "10.0.0.2"
    attacker_idx = n

    rows = []
    net = None
    defense_proc = None
    attack_proc = None

    try:
        log(f"=== Cenário: {n} hosts, controlador={args.controller} ===")

        net, hosts = build_network(n, args.controller)

        h1, h2 = hosts[0], hosts[1]
        attacker = hosts[attacker_idx - 1]
        attacker_iface = f"h{attacker_idx}-eth0"

        dry_csv = (
            f"{os.path.splitext(args.out)[0]}_"
            f"{n}_{args.controller}_dry.csv"
        )

        defense_proc = start_defense(
            args.controller,
            args,
            dry_run=True,
            csv_log=dry_csv
        )

        log("Medindo throughput SEM ataque...")

        for bw in measure_throughput(
            h1, h2, victim1_ip, args.runs, args.duration
        ):
            rows.append({
                "hosts": n,
                "controller": args.controller,
                "state": "sem_ataque",
                "run": None,
                "throughput_gbps": bw,
                "cpu_pct": None,
                "rss_kb": None
            })

        prepare_legitimate_arp(
            h1, h2, victim1_ip, victim2_ip, args.interval
        )

        attacker.cmd("sysctl -w net.ipv4.ip_forward=1")

        attack_proc = attacker.popen(
            f"arpspoof -i {attacker_iface} -r -t "
            f"{victim1_ip} {victim2_ip}",
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )

        log("Ataque ligado (dry-run). Aguardando o envenenamento...")
        time.sleep(5.0)

        log("Medindo throughput COM ataque, sem mitigação...")

        for bw in measure_throughput(
            h1, h2, victim1_ip, args.runs, args.duration
        ):
            rows.append({
                "hosts": n,
                "controller": args.controller,
                "state": "com_ataque_sem_mitigacao",
                "run": None,
                "throughput_gbps": bw,
                "cpu_pct": None,
                "rss_kb": None
            })

        attacker.cmd("pkill -9 arpspoof")

        if attack_proc:
            attack_proc.terminate()
            attack_proc = None

        stop_defense(defense_proc)
        defense_proc = None

        full_csv = (
            f"{os.path.splitext(args.out)[0]}_"
            f"{n}_{args.controller}_full.csv"
        )

        defense_proc = start_defense(
            args.controller,
            args,
            dry_run=False,
            csv_log=full_csv
        )

        prepare_legitimate_arp(
            h1, h2, victim1_ip, victim2_ip, args.interval
        )

        attacker.cmd("sysctl -w net.ipv4.ip_forward=1")

        attack_proc = attacker.popen(
            f"arpspoof -i {attacker_iface} -r -t "
            f"{victim1_ip} {victim2_ip}",
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )

        log(
            "Ataque ligado (com mitigação). "
            "Aguardando o bloqueio e verificando os caches ARP..."
        )

        mac1 = "00:00:00:00:00:01"
        mac2 = "00:00:00:00:00:02"

        arp_ok = wait_for_clean_arp(
            h1,
            h2,
            victim1_ip,
            victim2_ip,
            mac1,
            mac2,
            timeout=args.arp_timeout
        )

        if not arp_ok:
            rows.append({
                "hosts": n,
                "controller": args.controller,
                "state": "AVISO_arp_nao_confirmado_antes_da_medicao",
                "run": None,
                "throughput_gbps": None,
                "cpu_pct": None,
                "rss_kb": None
            })

        log("Medindo throughput COM mitigação e coletando recursos...")

        import threading

        pidstat_result = {}

        def _run_pidstat():
            cpu, rss, raw = run_pidstat(
                defense_proc.pid,
                interval=args.pidstat_interval,
                count=args.pidstat_count
            )

            pidstat_result["cpu"] = cpu
            pidstat_result["rss"] = rss

            with open(f"/tmp/pidstat_{n}_{args.controller}.log", "w") as f:
                f.write(raw)

        t = threading.Thread(target=_run_pidstat)
        t.start()

        bws = measure_throughput(
            h1, h2, victim1_ip, args.runs, args.duration
        )

        t.join()

        if any(bw is None for bw in bws):
            raise RuntimeError(
                "Falha ao medir throughput. "
                "Verifique a saída bruta do iperf."
            )

        for bw in bws:
            rows.append({
                "hosts": n,
                "controller": args.controller,
                "state": "com_mitigacao",
                "run": None,
                "throughput_gbps": bw,
                "cpu_pct": pidstat_result.get("cpu"),
                "rss_kb": pidstat_result.get("rss")
            })

        write_rows(args.out, rows)

        log(
            f"Cenário concluído. Resultados em {args.out} "
            f"(logs de detecção em {dry_csv} e {full_csv})."
        )

    finally:
        attacker_cmd_ok = False

        try:
            if net is not None:
                net.hosts[attacker_idx - 1].cmd("pkill -9 arpspoof")
                attacker_cmd_ok = True
        except Exception:
            pass

        if attack_proc:
            attack_proc.terminate()

        stop_defense(defense_proc)

        if net is not None:
            log("Encerrando a rede (net.stop())...")
            net.stop()

        log(
            "Limpeza concluída."
            + ("" if attacker_cmd_ok else " (aviso: não confirmou pkill do arpspoof)")
        )


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter
    )

    parser.add_argument(
        "--hosts",
        type=int,
        required=True,
        choices=[3, 10, 20]
    )

    parser.add_argument(
        "--controller",
        choices=["none", "pox"],
        required=True
    )

    parser.add_argument(
        "--out",
        required=True,
        help="CSV de saída (throughput e overhead)"
    )

    parser.add_argument(
        "--monitor-script",
        default="arp_mitm_mitigation.py",
        help="Caminho do monitor Scapy"
    )

    parser.add_argument(
        "--pox-dir",
        default=os.path.expanduser("~/pox"),
        help="Pasta do POX"
    )

    parser.add_argument(
        "--python",
        default="python3"
    )

    parser.add_argument(
        "--runs",
        type=int,
        default=3,
        help="Número de medições de iperf por estado"
    )

    parser.add_argument(
        "--duration",
        type=int,
        default=30,
        help="Duração de cada medição de iperf, em segundos"
    )

    parser.add_argument(
        "--interval",
        type=float,
        default=2.0,
        help="Intervalo de análise do monitor Scapy"
    )

    parser.add_argument(
        "--pidstat-interval",
        type=int,
        default=5
    )

    parser.add_argument(
        "--pidstat-count",
        type=int,
        default=12
    )

    parser.add_argument(
        "--arp-timeout",
        type=float,
        default=30.0,
        help="Tempo máximo para confirmar os MACs legítimos nas tabelas ARP"
    )

    args = parser.parse_args()

    if os.geteuid() != 0:
        sys.exit("Rode como root: sudo python3 run_experiment.py ...")

    run_scenario(args)


if __name__ == "__main__":
    main()
