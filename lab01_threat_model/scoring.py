"""Оцінювання загроз СКД лабораторії за CVSS v3.1 (ЛР1, варіант 4).

Система: контроль доступу до лабораторії за перепустками.
Пріоритетна категорія STRIDE: розкриття інформації (I).

Запуск з каталогу lab01_threat_model:
    python scoring.py
"""
from __future__ import annotations

from collections import Counter

from cvss import base_score

# вимоги варіанта (python -m common.variants 4 --lab 1)
MIN_THREATS = 12
MIN_HIGH_RISK = 3
HIGH = 7.0

# номер: (категорія STRIDE, елемент DFD, коротко, вектор CVSS)
THREATS = {
    "T-01": ("S", "E1", "прохід з клоном або чужою карткою",
             "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L"),
    "T-02": ("I", "F1", "скімінг MIFARE Classic, ключі секторів",
             "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "T-03": ("I", "F2", "перехоплення номерів на лінії Wiegand",
             "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "T-04": ("I", "F3,F4", "перехоплення списку доступу без TLS",
             "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "T-05": ("T", "F4", "підміна списку доступу (MITM)",
             "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N"),
    "T-06": ("E", "P2", "типовий пароль сервісного інтерфейсу",
             "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "T-07": ("S", "E2,P4", "підбір пароля адміністратора",
             "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "T-08": ("I", "P4", "IDOR у /api/holders/{id}",
             "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"),
    "T-09": ("I", "P4,F9", "публічний каталог /exports/ з CSV",
             "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "T-10": ("I", "P4,F9", "стек викликів у повідомленнях про помилки",
             "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "T-11": ("E", "P3", "немає перевірки ролі в API",
             "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"),
    "T-12": ("D", "P3", "важкі звіти без обмежень",
             "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H"),
    "T-13": ("I", "D1,D2", "СУБД відкрита, типовий пароль reports",
             "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "T-14": ("R", "D2", "зміна і видалення записів журналу",
             "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:N/I:H/A:N"),
    "T-15": ("I", "D4", "незашифровані дампи на диску кафедри",
             "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"),
    "T-16": ("I", "F18", "LDAP без TLS до системи контингенту",
             "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
}


def level(score: float) -> str:
    """Якісний рівень за таблицею 2.3 методички."""
    if score == 0:
        return "немає"
    if score < 4.0:
        return "низький"
    if score < 7.0:
        return "середній"
    if score < 9.0:
        return "високий"
    return "критичний"


def main() -> None:
    control = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert base_score(control) == 9.8, "калькулятор рахує неправильно"
    print(f"контрольний вектор: {base_score(control)}\n")

    rows = []
    for tid, (cat, elem, name, vector) in THREATS.items():
        score = base_score(vector)
        rows.append((tid, cat, elem, name, vector, score))
        mark = "*" if score >= HIGH else " "
        print(f"{tid} {cat} {elem:6} {vector[9:]:36} {score:4} {mark} "
              f"{level(score)}")

    high = [r for r in rows if r[5] >= HIGH]
    by_cat = Counter(r[1] for r in rows)
    top_score = max(r[5] for r in rows)
    top = [r[0] for r in rows if r[5] == top_score]

    print(f"\nзагроз усього: {len(rows)}, "
          f"високого ризику (>= {HIGH}): {len(high)}")
    cats = ", ".join(f"{c}={n}" for c, n in by_cat.most_common())
    print("за категоріями STRIDE:", cats)
    high.sort(key=lambda r: -r[5])
    print("високі:", ", ".join(f"{r[0]} ({r[5]})" for r in high))
    print(f"найвища оцінка {top_score}: {', '.join(top)}")

    ok = len(rows) >= MIN_THREATS and len(high) >= MIN_HIGH_RISK
    print("вимоги варіанта виконано" if ok else "вимоги варіанта НЕ виконано")


if __name__ == "__main__":
    main()
