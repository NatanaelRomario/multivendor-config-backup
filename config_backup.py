#!/usr/bin/env python3
"""
multivendor-config-backup: Automação de backup versionado, detecção de drift
(diff automático) e auditoria de segurança/compliance para equipamentos de rede
multi-vendor (Cisco IOS, Huawei VRP e MikroTik RouterOS).

Boas práticas aplicadas:
- Credenciais lidas exclusivamente via variáveis de ambiente (nunca hardcoded)
- Suporte a SSH real via Netmiko + modo --simulate offline com configs anonimizadas
- Detecção automática de alterações (difflib) comparando com o último backup salvo
- Motor de auditoria de segurança multi-vendor (Telnet, SNMP padrão, senhas fracas, NTP/SSH)
- Exportação de relatório consolidado em Markdown e JSON
"""

from __future__ import annotations

import argparse
import difflib
import json
import logging
import os
import re
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("multivendor_config_backup")

# Mapeamento de vendors suportados para o comando nativo de coleta e tipo Netmiko
VENDOR_PROFILES: dict[str, dict[str, str]] = {
    "cisco_ios": {
        "label": "Cisco IOS",
        "command": "show running-config",
        "netmiko_type": "cisco_ios",
    },
    "huawei_vrp": {
        "label": "Huawei VRP",
        "command": "display current-configuration",
        "netmiko_type": "huawei",
    },
    "mikrotik_routeros": {
        "label": "MikroTik RouterOS",
        "command": "/export terse",
        "netmiko_type": "mikrotik_routeros",
    },
}


@dataclass
class NetworkDevice:
    """Definição de um equipamento no inventário multi-vendor."""

    name: str
    host: str
    vendor: str
    role: str = "router"
    port: int = 22
    sample_config: str | None = None


@dataclass
class AuditFinding:
    """Achado de auditoria de segurança/compliance em uma configuração."""

    rule_id: str
    severity: str  # HIGH | MEDIUM | LOW
    title: str
    recommendation: str


@dataclass
class BackupResult:
    """Resultado consolidado de backup, diff e auditoria de um equipamento."""

    device_name: str
    host: str
    vendor: str
    command_used: str
    success: bool
    backup_file: str | None
    previous_backup_file: str | None
    drift_detected: bool
    diff_lines_added: int
    diff_lines_removed: int
    diff_preview: list[str] = field(default_factory=list)
    compliance_score: int = 100
    findings: list[AuditFinding] = field(default_factory=list)
    error: str | None = None
    timestamp: str = ""


def load_devices(path: Path) -> list[NetworkDevice]:
    """Carrega e valida o inventário JSON de dispositivos."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise ValueError("O inventário deve ser uma lista JSON de dispositivos.")

    devices: list[NetworkDevice] = []
    for item in raw:
        vendor = item["vendor"]
        if vendor not in VENDOR_PROFILES:
            supported = ", ".join(sorted(VENDOR_PROFILES))
            raise ValueError(f"Vendor não suportado '{vendor}'. Suportados: {supported}")
        devices.append(
            NetworkDevice(
                name=item["name"],
                host=item["host"],
                vendor=vendor,
                role=item.get("role", "router"),
                port=int(item.get("port", 22)),
                sample_config=item.get("sample_config"),
            )
        )
    return devices


def fetch_config_ssh(device: NetworkDevice, username: str, password: str, timeout: int = 15) -> str:
    """Coleta a configuração ativa via SSH usando Netmiko."""
    try:
        from netmiko import ConnectHandler  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            "Pacote 'netmiko' não instalado. Instale com 'pip install -r requirements.txt' "
            "ou execute com --simulate para demonstração offline."
        ) from exc

    profile = VENDOR_PROFILES[device.vendor]
    conn_params = {
        "device_type": profile["netmiko_type"],
        "host": device.host,
        "port": device.port,
        "username": username,
        "password": password,
        "conn_timeout": timeout,
    }
    with ConnectHandler(**conn_params) as conn:
        output: str = conn.send_command(profile["command"])
        return output


def fetch_config_simulated(device: NetworkDevice, base_dir: Path) -> str:
    """Carrega configuração anonimizada local para testes e demonstrações."""
    if not device.sample_config:
        raise FileNotFoundError(f"Dispositivo '{device.name}' não possui sample_config definido.")
    sample_path = (base_dir / device.sample_config).resolve()
    return sample_path.read_text(encoding="utf-8")


def audit_config(vendor: str, config_text: str) -> tuple[int, list[AuditFinding]]:
    """
    Executa auditoria estática de segurança e boas práticas de governança
    sobre configurações Cisco IOS, Huawei VRP e MikroTik RouterOS.
    """
    findings: list[AuditFinding] = []
    lower = config_text.lower()

    # 1. Telnet habilitado (inseguro — tráfego em texto claro)
    telnet_exposed = (
        (vendor == "cisco_ios" and bool(re.search(r"transport\s+input\s+.*\btelnet\b", lower)))
        or (vendor == "huawei_vrp" and "telnet server enable" in lower and "undo telnet server enable" not in lower)
        or (vendor == "mikrotik_routeros" and bool(re.search(r"set\s+telnet\b.*disabled=no", lower)))
    )
    if telnet_exposed:
        findings.append(
            AuditFinding(
                rule_id="SEC-001",
                severity="HIGH",
                title="Serviço Telnet habilitado para gerência",
                recommendation="Desabilitar Telnet e restringir o acesso administrativo exclusivamente a SSHv2 com ACL.",
            )
        )

    # 2. Comunidade SNMP padrão (public / private)
    snmp_default = bool(
        re.search(r"(snmp-server\s+community|snmp-agent\s+community|community\s+add\s+name=)\s*.*?\b(public|private)\b", lower)
    )
    if snmp_default:
        findings.append(
            AuditFinding(
                rule_id="SEC-002",
                severity="HIGH",
                title="Comunidade SNMP padrão ('public'/'private') detectada",
                recommendation="Migrar para SNMPv3 com autenticação/criptografia (authPriv) ou substituir comunidades padrão.",
            )
        )

    # 3. Senhas ou chaves em texto claro
    plaintext_cred = (
        (vendor == "cisco_ios" and bool(re.search(r"\bpassword\s+0\s+\S+", lower)) and "service password-encryption" not in lower)
        or (vendor == "huawei_vrp" and bool(re.search(r"password\s+simple\s+\S+", lower)))
        or (vendor == "mikrotik_routeros" and bool(re.search(r"set\s+www\b.*disabled=no", lower)))
    )
    if plaintext_cred:
        title = (
            "Gerência HTTP (porta 80) habilitada em texto claro"
            if vendor == "mikrotik_routeros"
            else "Credencial configurada em texto claro (sem cifra)"
        )
        findings.append(
            AuditFinding(
                rule_id="SEC-003",
                severity="HIGH",
                title=title,
                recommendation="Utilizar hashes fortes (secret/cipher) e desabilitar protocolos de gerência sem TLS.",
            )
        )

    # 4. Sincronização de relógio (NTP) ausente — crítico para correlação de logs/SIEM
    has_ntp = (
        ("ntp server" in lower)
        or ("ntp-service unicast-server" in lower)
        or ("/system ntp client" in lower)
    )
    if not has_ntp:
        findings.append(
            AuditFinding(
                rule_id="GOV-001",
                severity="MEDIUM",
                title="Sincronização NTP não identificada",
                recommendation="Configurar servidores NTP confiáveis para garantir precisão nos logs de auditoria e syslog.",
            )
        )

    # 5. Logging remoto (Syslog) ausente
    has_syslog = (
        bool(re.search(r"logging\s+(host\s+)?\d+\.\d+\.\d+\.\d+", lower))
        or ("info-center loghost" in lower)
        or ("/system logging action" in lower and "remote=" in lower)
    )
    if not has_syslog:
        findings.append(
            AuditFinding(
                rule_id="GOV-002",
                severity="LOW",
                title="Envio de logs para servidor Syslog remoto não identificado",
                recommendation="Centralizar logs em um servidor Syslog/SIEM para rastreabilidade de incidentes no NOC.",
            )
        )

    penalties = {"HIGH": 25, "MEDIUM": 15, "LOW": 10}
    score = max(0, 100 - sum(penalties.get(f.severity, 10) for f in findings))
    return score, findings


def get_latest_backup(device_backup_dir: Path) -> Path | None:
    """Retorna o backup anterior mais recente de um equipamento, se existir."""
    if not device_backup_dir.exists():
        return None
    files = sorted(device_backup_dir.glob("*.cfg"))
    return files[-1] if files else None


def compute_diff(previous_text: str, current_text: str, prev_name: str, curr_name: str) -> tuple[bool, int, int, list[str]]:
    """Calcula unified diff entre o backup anterior e o atual."""
    diff_lines = list(
        difflib.unified_diff(
            previous_text.splitlines(),
            current_text.splitlines(),
            fromfile=prev_name,
            tofile=curr_name,
            lineterm="",
        )
    )
    added = sum(1 for line in diff_lines if line.startswith("+") and not line.startswith("+++"))
    removed = sum(1 for line in diff_lines if line.startswith("-") and not line.startswith("---"))
    return bool(diff_lines), added, removed, diff_lines[:40]


def process_device(
    device: NetworkDevice,
    backup_root: Path,
    base_dir: Path,
    simulate: bool,
    username: str,
    password: str,
) -> BackupResult:
    """Executa coleta, persistência, diff e auditoria de um equipamento."""
    profile = VENDOR_PROFILES[device.vendor]
    now = datetime.now(timezone.utc)
    ts_slug = now.strftime("%Y%m%d_%H%M%S")
    ts_iso = now.isoformat(timespec="seconds")

    try:
        config_text = (
            fetch_config_simulated(device, base_dir=base_dir)
            if simulate
            else fetch_config_ssh(device, username=username, password=password)
        )
    except Exception as exc:
        logger.error("Falha ao coletar backup de %s (%s): %s", device.name, device.host, exc)
        return BackupResult(
            device_name=device.name,
            host=device.host,
            vendor=profile["label"],
            command_used=profile["command"],
            success=False,
            backup_file=None,
            previous_backup_file=None,
            drift_detected=False,
            diff_lines_added=0,
            diff_lines_removed=0,
            compliance_score=0,
            error=str(exc),
            timestamp=ts_iso,
        )

    device_dir = backup_root / device.name
    device_dir.mkdir(parents=True, exist_ok=True)
    previous_file = get_latest_backup(device_dir)

    new_file = device_dir / f"{ts_slug}.cfg"
    # Evita sobrescrever se executado duas vezes no mesmo segundo
    if new_file.exists():
        new_file = device_dir / f"{ts_slug}_{now.microsecond}.cfg"
    new_file.write_text(config_text, encoding="utf-8")

    drift_detected = False
    added = 0
    removed = 0
    diff_preview: list[str] = []
    if previous_file is not None:
        prev_text = previous_file.read_text(encoding="utf-8")
        drift_detected, added, removed, diff_preview = compute_diff(
            prev_text, config_text, previous_file.name, new_file.name
        )

    score, findings = audit_config(device.vendor, config_text)

    return BackupResult(
        device_name=device.name,
        host=device.host,
        vendor=profile["label"],
        command_used=profile["command"],
        success=True,
        backup_file=str(new_file),
        previous_backup_file=str(previous_file) if previous_file else None,
        drift_detected=drift_detected,
        diff_lines_added=added,
        diff_lines_removed=removed,
        diff_preview=diff_preview,
        compliance_score=score,
        findings=findings,
        timestamp=ts_iso,
    )


def render_markdown_report(results: list[BackupResult]) -> str:
    """Gera relatório executivo de backup, drift e compliance em Markdown."""
    lines = [
        "# Relatório de Backup & Auditoria Multi-Vendor",
        "",
        f"- **Gerado em (UTC):** {datetime.now(timezone.utc).isoformat(timespec='seconds')}",
        f"- **Total de dispositivos:** {len(results)}",
        f"- **Backups bem-sucedidos:** {sum(1 for r in results if r.success)}",
        f"- **Dispositivos com alteração (drift):** {sum(1 for r in results if r.drift_detected)}",
        "",
        "## Resumo por Equipamento",
        "",
        "| Dispositivo | Host | Vendor | Status | Drift | Compliance | Achados |",
        "|---|---|---|---|---|---|---|",
    ]

    for r in results:
        status = "OK" if r.success else f"ERRO ({r.error})"
        drift = f"SIM (+{r.diff_lines_added}/-{r.diff_lines_removed})" if r.drift_detected else "NÃO"
        lines.append(
            f"| `{r.device_name}` | `{r.host}` | {r.vendor} | {status} | {drift} | **{r.compliance_score}/100** | {len(r.findings)} |"
        )

    lines.append("")
    lines.append("## Detalhamento de Achados de Segurança & Governança")
    lines.append("")

    for r in results:
        lines.append(f"### {r.device_name} ({r.vendor} — `{r.host}`)")
        if not r.success:
            lines.append(f"- **Erro na coleta:** {r.error}")
        elif not r.findings:
            lines.append("- Nenhuma não conformidade encontrada.")
        else:
            for f in r.findings:
                lines.append(f"- **[{f.severity}] {f.rule_id} — {f.title}:** {f.recommendation}")

        if r.drift_detected and r.diff_preview:
            lines.append("")
            lines.append("```diff")
            lines.extend(r.diff_preview)
            lines.append("```")
        lines.append("")

    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Backup automatizado, detecção de drift e auditoria de segurança multi-vendor (Cisco/Huawei/MikroTik)."
    )
    parser.add_argument(
        "-i",
        "--inventory",
        type=Path,
        default=Path(__file__).parent / "devices.example.json",
        help="Inventário JSON de dispositivos (padrão: devices.example.json).",
    )
    parser.add_argument(
        "-b",
        "--backup-dir",
        type=Path,
        default=Path(__file__).parent / "backups",
        help="Diretório de saída para os backups versionados.",
    )
    parser.add_argument(
        "-r",
        "--report-dir",
        type=Path,
        default=Path(__file__).parent / "reports",
        help="Diretório de saída para os relatórios Markdown e JSON.",
    )
    parser.add_argument(
        "--simulate",
        action="store_true",
        help="Executa com configurações anonimizadas locais (sem conexão SSH real).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    devices = load_devices(args.inventory)

    username = os.getenv("NETOPS_USER", "")
    password = os.getenv("NETOPS_PASSWORD", "")
    if not args.simulate and (not username or not password):
        logger.error("Defina as variáveis de ambiente NETOPS_USER e NETOPS_PASSWORD (ou use --simulate).")
        return 1

    mode_label = "SIMULADO (DEMO)" if args.simulate else "SSH (NETMIKO)"
    logger.info("Iniciando backup e auditoria de %d equipamentos [%s]...", len(devices), mode_label)

    base_dir = args.inventory.resolve().parent
    results = [
        process_device(
            device=dev,
            backup_root=args.backup_dir,
            base_dir=base_dir,
            simulate=args.simulate,
            username=username,
            password=password,
        )
        for dev in devices
    ]

    args.report_dir.mkdir(parents=True, exist_ok=True)
    md_path = args.report_dir / "audit_report.md"
    json_path = args.report_dir / "audit_report.json"

    md_content = render_markdown_report(results)
    md_path.write_text(md_content, encoding="utf-8")
    json_path.write_text(
        json.dumps([asdict(r) for r in results], indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    print(md_content)
    logger.info("Relatórios salvos em: %s e %s", md_path, json_path)

    return 0 if all(r.success for r in results) else 2


if __name__ == "__main__":
    sys.exit(main())
