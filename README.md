# multivendor-config-backup 🛡️🔁

Ferramenta CLI em **Python** para **automação de backup versionado, detecção de alterações (*config drift*) e auditoria de segurança** em redes multi-vendor: **Cisco IOS**, **Huawei VRP** e **MikroTik RouterOS**.

> Todas as configurações de exemplo utilizam endereços IP de documentação (**RFC 5737**) e topologias fictícias, sem qualquer dado real ou credencial exposta.

---

## Principais Recursos
- **Suporte Multi-Vendor nativo:**
  - `cisco_ios` → `show running-config`
  - `huawei_vrp` → `display current-configuration`
  - `mikrotik_routeros` → `/export terse`
- **Credenciais seguras:** leitura estrita por variáveis de ambiente (`NETOPS_USER`, `NETOPS_PASSWORD`), sem senhas no código.
- **Backup versionado + detecção de *Config Drift*:** salva cada coleta com timestamp em `backups/<dispositivo>/` e gera `unified diff` automático comparando com o backup anterior.
- **Auditoria automática de Segurança & Governança:** identifica Telnet ativo (`SEC-001`), comunidades SNMP padrão (`SEC-002`), credenciais/gerência em texto claro (`SEC-003`), ausência de NTP (`GOV-001`) e ausência de Syslog remoto (`GOV-002`), atribuindo um score de compliance (`0–100`).
- **Relatórios executivos:** gera `reports/audit_report.md` e `reports/audit_report.json`.
- **Modo demonstração (`--simulate`):** roda todo o fluxo offline com configurações anonimizadas realistas.

---

## Como Executar

### 1. Modo demonstração (offline, sem dependências externas)
```bash
python config_backup.py --simulate
```

### 2. Modo produção via SSH (Netmiko)
```bash
pip install -r requirements.txt
export NETOPS_USER="seu_usuario_netops"
export NETOPS_PASSWORD="sua_senha_segura"
python config_backup.py --inventory devices.example.json
```

### 3. Executar os testes automatizados
```bash
python -m unittest discover -v
```

---

## Autor
**Natanael Brito** — Redes, Infraestrutura Crítica & Automação (Python, Linux & IA)  
[LinkedIn](https://www.linkedin.com/in/natanael-romario/) · [GitHub](https://github.com/NatanaelRomario)
