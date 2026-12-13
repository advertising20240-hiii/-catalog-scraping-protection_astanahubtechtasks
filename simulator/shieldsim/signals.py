"""Каталог признаков с идентификаторами: навигация NV1..NV7, повторяемость RP1..RP2, остальные группы
сохраняют идентификаторы документа (V*, H*, B*, N*, G*). Это соответствие «имя причины в движке -> ID»;
веса в config.Weights придуманы автором прототипа и не равны весам документа."""
from __future__ import annotations

# (ID, группа, имя причины в движке, коротко)
SIGNALS = [
    ("V1", "Скорость", "rate_over_limit / fast_10s / ip_rate_high", "страниц событий за 1 мин (и всплеск за 10 с)"),
    ("V2", "Скорость", "pages_10min", "страниц событий за 10 мин"),
    ("V3", "Скорость", "regular_intervals", "ровность интервалов"),
    ("V4", "Скорость", "-", "нет пауз на чтение (не реализован в прототипе)"),
    ("H1", "Скорость (жёсткий)", "impossible_speed", "> 3 стр/с в течение 30 с"),
    ("NV1", "Навигация", "direct_entry", "прямые заходы без Referer каталога"),
    ("NV2", "Навигация", "sequential_ids / id_enumeration", "последовательный перебор, числовые ID"),
    ("NV3", "Навигация", "coverage_150/400/1000, cluster_coverage_*", "покрытие каталога"),
    ("NV4", "Навигация", "seat_ratio", "нетипичная воронка: много схем зала"),
    ("NV5", "Навигация", "no_checkout", "нет переходов в покупку"),
    ("NV6", "Навигация", "uniform_interest", "равномерность интереса: доля D1 к непопулярным событиям"),
    ("NV7", "Навигация", "seat_minutes_per_purchase / expired_holds_streak / unpaid_holds_aggregate", "минуты просмотра схем без покупки; удержания, истекшие без оплаты (+20 после двух подряд; агрегат по ASN и редкому кластеру)"),
    ("RP1", "Повторяемость", "periodic_repeats", "периодические повторы схем/цен"),
    ("RP2", "Повторяемость", "sync_with_changes", "синхронность с изменениями цен"),
    ("B1", "Браузер", "no_cs_js / no_js_exec", "нет cs_js"),
    ("B2", "Браузер", "no_static_assets / cluster_no_browser_behavior", "нет статики"),
    ("B3", "Браузер", "no_input_events", "нет событий ввода"),
    ("B4", "Браузер", "anon_stream_fast", "поток без cookie"),
    ("B5", "Браузер", "library_tls / ua_ja4_mismatch", "противоречие UA и известного отпечатка (неизвестный JA4 нового релиза не считается)"),
    ("B6", "Браузер", "client_hints_mismatch / headless_artifact", "мелкие несоответствия"),
    ("N1", "Сеть", "hosting_asn", "дата-центр или хостинг"),
    ("N2", "Сеть", "vpn_proxy", "известный прокси/VPN"),
    ("N3", "Сеть", "many_ips_per_fingerprint", "много IP на редкий отпечаток"),
    ("N4", "Сеть", "many_uas_per_fingerprint", "много UA на отпечаток"),
    ("N5", "Сеть", "-", "одна сессия из многих сетей (не реализован)"),
    ("H2", "Жёсткий", "honeypot_hit", "honeypot"),
    ("H3", "Жёсткий", "fake_search_ua", "поддельный поисковик (завершённая отрицательная проверка)"),
    ("H4", "Жёсткий", "token_other_session", "чужой токен схемы зала"),
    ("G1", "Доверие", "credit_inputs / credit_statics", "cs_js с вводом и статикой"),
    ("G2", "Доверие", "credit_purchase", "покупка в сессии"),
    ("G3", "Доверие", "credit_t3", "недавно пройдена проверка T3"),
    ("G4", "Доверие", "-", "аттестация приложения (не реализована)"),
]

REASON_ID = {
    "rate_over_limit": "V1", "fast_10s": "V1", "ip_rate_high": "V1", "pages_10min": "V2", "regular_intervals": "V3",
    "impossible_speed": "H1", "direct_entry": "NV1", "sequential_ids": "NV2", "id_enumeration": "NV2",
    "coverage_150": "NV3", "coverage_400": "NV3", "coverage_1000": "NV3", "cluster_coverage_300": "NV3",
    "cluster_coverage_1000": "NV3", "seat_ratio": "NV4", "no_checkout": "NV5", "uniform_interest": "NV6",
    "seat_minutes_per_purchase": "NV7", "expired_holds_streak": "NV7", "unpaid_holds_aggregate": "NV7", "periodic_repeats": "RP1", "sync_with_changes": "RP2",
    "no_cs_js": "B1", "no_js_exec": "B1", "no_static_assets": "B2", "cluster_no_browser_behavior": "B2",
    "no_input_events": "B3", "anon_stream_fast": "B4", "library_tls": "B5", "ua_ja4_mismatch": "B5",
    "client_hints_mismatch": "B6", "headless_artifact": "B6", "hosting_asn": "N1", "vpn_proxy": "N2",
    "many_ips_per_fingerprint": "N3", "many_uas_per_fingerprint": "N4", "honeypot_hit": "H2",
    "fake_search_ua": "H3", "token_other_session": "H4",
}


def signal_ids(reasons) -> list:
    return sorted({REASON_ID[r] for r in reasons if r in REASON_ID})
