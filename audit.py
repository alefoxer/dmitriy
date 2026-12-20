"""Проверка передачи файлов по журналу Suricata."""

import argparse
import json
import logging
import os
import re
from ipaddress import ip_address
from pathlib import Path

import pandas as pd
import requests
from matplotlib.figure import Figure

BASE = Path(__file__).resolve().parent
LEVELS = ["низкий", "средний", "высокий", "критический"]
COLORS = ["#437461", "#C88D25", "#CE5836", "#84234B"]
FIELDS = ["file", "sha256", "copies", "receivers", "addresses", "cve", "cvss",
          "vt_malicious", "vt_source", "risk_score", "risk_level", "reason", "action"]
logger = logging.getLogger("audit")


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def arguments():
    parser = argparse.ArgumentParser(description="Анализ передачи файлов")
    parser.add_argument("--input", type=Path, help="Путь к журналу Suricata")
    parser.add_argument("--out", type=Path, help="Куда записать результат")
    parser.add_argument("--hosts", type=int, help="Минимальное число получателей")
    parser.add_argument("--cvss", type=float, help="Порог CVSS")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--offline", action="store_true", help="Не обращаться к сети")
    mode.add_argument("--notify", action="store_true", help="Отправлять сообщения в Telegram")
    args = parser.parse_args()
    cfg = read_json(BASE / "settings.example.json")
    local = BASE / "settings.json"
    if local.exists():
        cfg.update(read_json(local))
    if args.hosts is not None:
        cfg["min_receivers"] = args.hosts
    if args.cvss is not None:
        cfg["min_cvss"] = args.cvss
    a, b, c = cfg["levels"]
    if not (0 < a < b < c <= 100 and cfg["min_receivers"] >= 1 and
            0 <= cfg["min_cvss"] <= 10 and cfg["timeout"] > 0):
        parser.error("Проверьте пороги и время ожидания")
    if not all(0 <= score <= 10 for score in cfg["cvss"].values()):
        parser.error("Оценка CVSS должна быть от 0 до 10")
    cfg["vt_key"] = os.getenv("VT_API_KEY") or cfg["vt_key"]
    cfg["events"] = args.input or BASE / cfg["events"]
    cfg["output"] = args.out or BASE / cfg["output"]
    return cfg, args


def load_files(path):
    records, alerts = [], {}
    try:
        with path.open("rb") as stream:
            for number, line in enumerate(stream, 1):
                try:
                    event = json.loads(line)
                    kind = event["event_type"]
                    if kind not in ("alert", "fileinfo"):
                        continue
                    flow = int(event["flow_id"])
                    if kind == "alert":
                        text = str(event["alert"]).upper().replace("_", "-")
                        codes = re.findall(r"CVE-\d{4}-\d{4,10}", text)
                        alerts.setdefault(flow, set()).update(codes)
                        continue
                    file = event["fileinfo"]
                    digest = file["sha256"].lower()
                    if not re.fullmatch("[a-f0-9]{64}", digest):
                        raise ValueError
                    name = Path(file["filename"]).name
                    if not name:
                        raise ValueError
                    records.append((flow, digest, name, str(ip_address(event["dest_ip"]))))
                except (KeyError, ValueError, TypeError, AttributeError, OverflowError):
                    logger.warning("Не удалось прочитать строку %d", number)
    except OSError as error:
        logger.warning("Журнал недоступен: %s", error)
    # Предупреждение может встретиться и после записи о передаче файла.
    return pd.DataFrame(records, columns=["flow", "sha256", "name", "host"]), alerts


def lookup(digest, cfg):
    try:
        response = requests.get("https://www.virustotal.com/api/v3/files/" + digest,
                                headers={"x-apikey": cfg["vt_key"]}, timeout=cfg["timeout"],
                                allow_redirects=False)
        if response.status_code == 429:
            return None, "Лимит запросов (429)"
        if response.status_code != 200:
            return None, f"HTTP {response.status_code}"
        data = response.json()["data"]
        count = data["attributes"]["last_analysis_stats"]["malicious"]
        if data["id"] != digest or type(count) is not int or count < 0:
            raise ValueError
        return count, "API"
    except requests.Timeout:
        return None, "Тайм-аут"
    except requests.RequestException:
        return None, "Ошибка сети"
    except (ValueError, KeyError, TypeError):
        return None, "Ошибка ответа"


def reputation(files, cfg, offline):
    try:
        saved = read_json(BASE / "data/virustotal.json")["malicious"]
        if not isinstance(saved, dict) or not all(type(v) is int and v >= 0 for v in saved.values()):
            raise ValueError
    except (ValueError, KeyError, OSError, TypeError):
        logger.warning("Не удалось прочитать пример VirusTotal")
        saved = {}
    # Отправляю только хеши из списка. Сами файлы остаются на компьютере.
    allowed = cfg.get("hashes", list(saved))
    hashes = [h for h in allowed if re.fullmatch("[a-f0-9]{64}", h)]
    if not files.empty:
        hashes = sorted(set(hashes) & set(files["sha256"]))
    results = {}
    for digest in hashes:
        if offline or not cfg["vt_key"]:
            if digest in saved:
                results[digest] = (saved[digest], "Сохранённый ответ")
            continue
        count, status = lookup(digest, cfg)
        results[digest] = (count, status)
        if count is None:
            logger.warning("VirusTotal, %s: %s", digest[:10], status)
            if status != "HTTP 404":
                break
    return results


def risk(hosts, changed, cvss, hits, levels):
    score = 5 * min(hosts, 5) + int(4 * cvss) + min(40, 8 * (hits or 0))
    if changed:
        score += 20
    score = min(score, 100)
    medium, high, critical = levels
    if score >= critical:
        return score, "критический"
    if score >= high:
        return score, "высокий"
    if score >= medium:
        return score, "средний"
    return score, "низкий"


def analyze(files, alerts, checks, cfg):
    findings = []
    # Один и тот же файл может передаваться под разными именами.
    for digest in sorted(set(files["sha256"]) | set(checks)):
        group = files[files["sha256"] == digest]
        hosts = sorted(set(group["host"]))
        names = sorted(set(group["name"]))
        changed = len({Path(name).suffix.lower() for name in names}) > 1
        codes = sorted({c for flow in group["flow"] for c in alerts.get(flow, [])})
        cvss = max((cfg["cvss"].get(code, 0) for code in codes), default=0)
        hits, origin = checks.get(digest, (None, "Нет данных"))
        reasons = []
        if len(hosts) >= cfg["min_receivers"]:
            reasons.append("Много получателей")
        if changed:
            reasons.append("Разные расширения")
        if cvss and cvss >= cfg["min_cvss"]:
            reasons.append("Предупреждение с высоким CVSS")
        if hits:
            reasons.append("Срабатывания VirusTotal")
        if not reasons:
            continue
        score, level = risk(len(hosts), changed, cvss, hits, cfg["levels"])
        findings.append({
            "file": " / ".join(names) or digest[:12], "sha256": digest,
            "copies": len(group), "receivers": len(hosts), "addresses": ", ".join(hosts),
            "cve": ", ".join(codes), "cvss": cvss or "", "vt_malicious": hits,
            "vt_source": origin, "risk_score": score, "risk_level": level,
            "reason": ", ".join(reasons)
        })
    return sorted(findings, key=lambda row: -row["risk_score"])


def react(row, cfg, notify):
    level = row["risk_level"]
    message = f"{row['file']} — риск {level}, {row['risk_score']}/100. {row['reason']}"
    logger.info(message)
    actions = ["Журнал"]
    if level != "низкий":
        print(message)
        actions.append("Предупреждение")
    if level == "критический":
        print("  Имитация блокировки по SHA-256", row["sha256"][:12])
        actions.append("Блокировка (имитация)")
    if level in ("высокий", "критический"):
        if not notify:
            print("  Имитация сообщения в Telegram")
            actions.append("Telegram (имитация)")
        else:
            try:
                if not cfg["telegram_token"] or not cfg["chat_id"]:
                    raise ValueError
                url = f"https://api.telegram.org/bot{cfg['telegram_token']}/sendMessage"
                result = requests.post(url, json={"chat_id": cfg["chat_id"], "text": message},
                                       timeout=cfg["timeout"], allow_redirects=False)
                if result.status_code != 200 or not result.json()["ok"]:
                    raise ValueError
                actions.append("Telegram отправлен")
            except (requests.RequestException, KeyError, ValueError, TypeError):
                logger.warning("Не удалось отправить сообщение")
                actions.append("Ошибка Telegram")
    return ", ".join(actions)


def export(rows, folder):
    folder.mkdir(parents=True, exist_ok=True)
    table = pd.DataFrame(rows, columns=FIELDS)
    table["vt_malicious"] = table["vt_malicious"].astype("Int64")
    # Имя из чужого лога не должно стать формулой при открытии CSV в Excel.
    table["file"] = table["file"].apply(lambda s: "'" + s if s.lstrip().startswith(("=", "+", "-", "@")) else s)
    table.to_csv(folder / "audit.csv", sep=";", encoding="utf-8-sig", index=False)

    fig = Figure(figsize=(9, 4.8), tight_layout=True)
    ax = fig.subplots()
    ax.set_title("Сколько раз передали каждый файл", loc="left", fontsize=17, weight="bold", pad=18)
    if rows:
        top = sorted(rows, key=lambda row: -row["copies"])[:5]
        for offset, field, color, label in [
            (-0.18, "copies", "#334178", "Передачи"), (0.18, "receivers", "#199B92", "Получатели")
        ]:
            bars = ax.barh([i + offset for i in range(len(top))], [r[field] for r in top],
                           color=color, height=0.32, label=label)
            ax.bar_label(bars, padding=5, color="#1F2940", weight="bold")
        ax.set_yticks(range(len(top)), [r["file"][:28] for r in top])
        ax.invert_yaxis()
        ax.set_xlim(0, 1.15 * max(1, top[0]["copies"]))
        ax.legend(loc="upper center", bbox_to_anchor=(0.5, 0), ncol=2, frameon=False)
    else:
        ax.text(0.5, 0.5, "Подозрительных файлов нет", ha="center")
    ax.set_xticks([])
    ax.tick_params(length=0, pad=10)
    ax.spines[:].set_visible(False)
    fig.savefig(folder / "transfers.png", dpi=150)

    fig = Figure(figsize=(8, 4.5), tight_layout=True)
    ax = fig.subplots()
    ax.set_title("Файлы по уровню риска", fontsize=17, weight="bold", pad=14)
    if rows:
        counts = [sum(row["risk_level"] == name for row in rows) for name in LEVELS]
        ax.pie(counts, colors=COLORS, startangle=90, counterclock=False,
               wedgeprops={"width": 0.35, "edgecolor": "white", "linewidth": 3})
        ax.text(0, 0, str(len(rows)), ha="center", va="center", fontsize=30, weight="bold")
        labels = [f"{name.capitalize()} — {n}" for name, n in zip(LEVELS, counts)]
        ax.legend(labels, loc="center left", bbox_to_anchor=(1, 0.5), frameon=False, fontsize=12)
    else:
        ax.axis("off")
        ax.text(0.5, 0.5, "Угроз нет", ha="center")
    fig.savefig(folder / "risk.png", dpi=150)


def main():
    cfg, args = arguments()
    journal = BASE / cfg["log"]
    journal.parent.mkdir(parents=True, exist_ok=True)
    console = logging.StreamHandler()
    console.setLevel(logging.WARNING)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
                        handlers=[logging.FileHandler(journal, encoding="utf-8"), console])
    files, alerts = load_files(cfg["events"])
    checks = reputation(files, cfg, args.offline)
    logger.info("Передач %d, записей VirusTotal %d", len(files), len(checks))
    received = sum(count is not None for count, _ in checks.values())
    print(f"Передач: {len(files)}. Результатов VirusTotal: {received}.")
    rows = analyze(files, alerts, checks, cfg)
    for row in rows:
        row["action"] = react(row, cfg, args.notify)
        logger.info("%s: %s", row["sha256"][:12], row["action"])
    export(rows, cfg["output"])
    print(f"Файлов в отчёте: {len(rows)}. Папка: {cfg['output']}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        raise SystemExit("Проверьте пути к файлам и настройки в JSON.")
