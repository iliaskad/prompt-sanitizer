#!/usr/bin/env python3
"""SafePrompt CLI — redact sensitive data from text files offline, and restore AI answers.

    python safeprompt_cli.py redact prompt.txt            # -> prompt.redacted.txt + safeprompt-map.json
    python safeprompt_cli.py restore answer.txt           # -> answer.restored.txt (uses safeprompt-map.json)
    python safeprompt_cli.py scan notes.md logs/*.txt     # list findings; exit code 1 if anything found
    cat prompt.txt | python safeprompt_cli.py redact - | pbcopy

Same detection engine as safeprompt.html, ported pattern for pattern (tests/parity.js checks they
agree). Standard library only. If spaCy and a model are installed (see README), names are also
checked with the local AI model; --no-ner turns that off.

The map file holds your ORIGINAL values so answers can be restored. Keep it private; delete it
(or run with --no-map) when you are done.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

HERE = Path(__file__).resolve().parent

# ============================================================================================
# JS-flavoured regex -> Python `re`
# The browser engine uses \p{L}/\p{Lu}/\p{Ll}/\p{N}, which stdlib `re` lacks. We build those
# classes from the Unicode database once and translate the JS sources, so both engines run
# the exact same pattern text. \d, \w and \b are mapped to their ASCII-only JS meaning.
# ============================================================================================

def _unicode_classes() -> dict[str, str]:
    want = {"L": lambda c: c[0] == "L", "Lu": lambda c: c == "Lu", "Ll": lambda c: c == "Ll",
            "N": lambda c: c[0] == "N", "M": lambda c: c[0] == "M"}
    ranges: dict[str, list[list[int]]] = {k: [] for k in want}
    for cp in range(0x10000):
        if 0xD800 <= cp <= 0xDFFF:
            continue
        cat = unicodedata.category(chr(cp))
        for name, pred in want.items():
            if pred(cat):
                r = ranges[name]
                if r and r[-1][1] == cp - 1:
                    r[-1][1] = cp
                else:
                    r.append([cp, cp])
    return {k: "".join(f"\\u{a:04x}" if a == b else f"\\u{a:04x}-\\u{b:04x}" for a, b in v) for k, v in ranges.items()}


PROPS = _unicode_classes()
_ASCII_W = "A-Za-z0-9_"
_JS_WB = rf"(?:(?<=[{_ASCII_W}])(?![{_ASCII_W}])|(?<![{_ASCII_W}])(?=[{_ASCII_W}]))"


def js2py(src: str) -> str:
    out, i, in_cls = [], 0, False
    while i < len(src):
        c = src[i]
        if c == "\\" and i + 1 < len(src):
            n = src[i + 1]
            if n == "p" and src[i + 2:i + 3] == "{":
                j = src.index("}", i)
                body = PROPS[src[i + 3:j]]
                out.append(body if in_cls else f"[{body}]")
                i = j + 1
                continue
            if n == "d":
                out.append("0-9" if in_cls else "[0-9]")
            elif n == "w":
                out.append(_ASCII_W if in_cls else f"[{_ASCII_W}]")
            elif n == "b" and not in_cls:
                out.append(_JS_WB)
            elif n == "/":
                out.append("/")
            else:
                out.append(src[i:i + 2])
            i += 2
            continue
        if c == "[" and not in_cls:
            in_cls = True
        elif c == "]" and in_cls:
            in_cls = False
        out.append(c)
        i += 1
    return "".join(out)


def C(src: str, flags: str = "") -> re.Pattern:
    return re.compile(js2py(src), re.IGNORECASE if "i" in flags else 0)


def is_cyr(s: str) -> bool:
    return any("Ѐ" <= ch <= "ԯ" or "ᲀ" <= ch <= "᲏" or "ⷠ" <= ch <= "ⷿ"
               or "Ꙁ" <= ch <= "ꚟ" for ch in s)


# ============================================================================================
# Categories (same as the page)
# ============================================================================================
TYPES = {
    "PERSON": ("Names", True), "ORG": ("Organizations", True), "ADDRESS": ("Street addresses", True),
    "LOCATION": ("Cities & places", False), "EMAIL": ("Emails", True), "PHONE": ("Phones", True),
    "PIN": ("Personal PIN", True), "TAX_ID": ("Company INN / TIN", True), "PASSPORT": ("Passport / ID card", True),
    "DOB": ("Birth dates", True), "PLATE": ("Car plates", True), "CARD": ("Bank cards", True),
    "BANK_ACCOUNT": ("Bank accounts", True), "IBAN": ("IBAN", True), "CRYPTO": ("Crypto wallets", True),
    "API_KEY": ("API keys & tokens", True), "PASSWORD": ("Passwords", True), "PRIVATE_KEY": ("Private keys", True),
    "CONN_STRING": ("DB connection URLs", True), "SECRET": ("Random-looking secrets", True),
    "DOMAIN": ("Domains & websites", True), "ACCOUNT": ("Accounts in links", True), "IP": ("IP addresses", True), "MAC": ("MAC addresses", True), "CUSTOM": ("Your terms", True),
}
TAG = {"CUSTOM": "PRIVATE"}

# ============================================================================================
# Validators
# ============================================================================================

def luhn(d: str) -> bool:
    s, alt = 0, False
    for ch in reversed(d):
        n = int(ch)
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        s += n
        alt = not alt
    return s % 10 == 0


def iban_valid(s: str) -> bool:
    s = re.sub(r"\s", "", s).upper()
    if not 15 <= len(s) <= 34 or not re.fullmatch(r"[A-Z]{2}[0-9]{2}[A-Z0-9]+", s):
        return False
    m = 0
    for ch in s[4:] + s[:4]:
        for c in (ch if ch.isdigit() else str(ord(ch) - 55)):
            m = (m * 10 + int(c)) % 97
    return m == 1


def iban_refine(v: str) -> Optional[str]:
    for e in range(len(v), 14, -1):
        if re.match(r"[A-Z0-9]", v[e - 1]) and iban_valid(v[:e]):
            return v[:e]
    return None


def entropy(s: str) -> float:
    f: dict[str, int] = {}
    for c in s:
        f[c] = f.get(c, 0) + 1
    return -sum(n / len(s) * math.log2(n / len(s)) for n in f.values())


def ipv6ok(v: str) -> bool:
    if v.count("::") > 1:
        return False
    parts = v.split(":")
    groups = [p for p in parts if p]
    if len(groups) < 2 or len(parts) > 9:
        return False
    if "::" not in v and len(parts) != 8:
        return False
    return all(len(g) <= 4 for g in groups) and any(re.search("[a-fA-F]", g) or len(g) >= 3 for g in groups)


def card_ok(v: str) -> bool:
    d = re.sub(r"\D", "", v)
    return 13 <= len(d) <= 19 and d[0] in "234569" and luhn(d)


def ipv4_ok(v: str) -> bool:
    return all(int(o) <= 255 and (len(o) == 1 or o[0] != "0") for o in v.split("."))


def secret_ok(v: str) -> bool:
    return (bool(re.search("[a-z]", v)) and bool(re.search("[A-Z]", v)) and len(re.findall("[0-9]", v)) >= 3
            and entropy(v) >= 3.7 and not re.fullmatch(r"(?:[A-Za-z]+[/_-])+[A-Za-z0-9]+", v))


# ============================================================================================
# Name knowledge
# ============================================================================================
SUFFIXES = ("а у ом ой ою е ы и ю я ем ей ым ых ге ке га ка го ко гө кө дин дын дун дүн нин нын нун нүн тин тын тун түн "
            "ди ды ду дү ни ны ну нү ти ты ту тү дан ден дон дөн тан тен тон төн нан нен нон нөн да де до дө та те то тө").split()
SUFFIX_RE = "|".join(sorted(SUFFIXES, key=len, reverse=True))

FIRST = set(("""
Айбек Азамат Алмаз Алмазбек Алтынбек Асан Бакыт Бакытбек Бектур Болот Данияр Жаныбек Жоомарт Замир Илим Канат
Кубат Кубанычбек Мирлан Мирбек Нурбек Нурлан Нурсултан Санжар Темирлан Талант Тимур Улан Урмат Эмиль Эрлан
Эрмек Эльдар Адилет Арсен Медер Максат Марат Руслан Чынгыз Чингиз Акылбек Айдар Бекзат Жыргалбек Нурдин Садыр
Таалай Темир Улукбек Эркин Курманбек Жеңиш Кайрат Мелис Нурэл Самат Султан Азиз Бахтияр Байэл Бекжан Бектен
Канатбек Медербек Ислам Исмаил Рамис Ринат Атай Жусуп Мухаммед Абдулла Айгерим Айгуль Айжан Айнура Айпери
Айсулуу Айдана Акмарал Асель Асел Бермет Бегимай Гулназ Гульнара Динара Жылдыз Жибек Жамиля Зарина Калыйман
Мээрим Назгуль Нургуль Нуриза Сезим Толгонай Чолпон Эльмира Элнура Алина Аида Айсана Камила Мадина Салтанат
Чынара Чинара Гулзат Бактыгуль Мариям Мерим Айзада Айбийке Нурайым Аселя Айжамал Венера Гулмира Назира Перизат
Самара Уулжан Александр Алексей Андрей Анна Антон Артём Артем Валентина Виктор Владимир Дмитрий Евгений
Екатерина Елена Иван Игорь Ирина Мария Максим Михаил Наталья Николай Ольга Павел Роман Светлана Сергей Татьяна
Юлия Юрий Ксения Дарья Олег Никита Кирилл Денис Илья Анастасия Людмила Галина Константин Василий Пётр Петр
Григорий Оксана Вадим Валерий Евгения Марина Полина Софья Вячеслав Aibek Aybek Azamat Almaz Almazbek Bakyt
Bolot Daniyar Kanat Kubat Mirlan Nurlan Nursultan Talant Timur Ulan Urmat Emil Erlan Ermek Eldar Adilet Arsen
Meder Maksat Marat Ruslan Chyngyz Chingiz Aidar Aigerim Aigul Aizhan Ainura Aiperi Aisuluu Asel Bermet Begimai
Gulnaz Gulnara Dinara Zhyldyz Jyldyz Zhibek Zarina Meerim Nazgul Nurgul Sezim Tolgonai Cholpon Elmira Elnura
Aida Kamila Madina Saltanat Chynara Kairat Sultan Samat Temirlan Sanzhar Bektur Nurbek Mirbek Ainura Aidana
John Michael David James Robert William Thomas Daniel Matthew Andrew Joseph Christopher Mary Jennifer
Elizabeth Sarah Jessica Emily Emma Olivia Sophia Anna Maria Alexander Alex Peter Paul George Kevin Brian Laura
Linda Susan Karen Nancy Steven Richard
""").split())
NOT_NAMES = set(("""Кыргызстан Кыргызстана Бишкек Бишкеке Россия Москва Казахстан Узбекистан Ош Google Microsoft Apple Amazon Telegram WhatsApp Python Java Excel Word""").split())

PATRO_CYR = re.compile(r"(?:(?:ович|евич|ьич)(?:а|у|ем|ом|е)?|(?:овн|евн|ичн|иничн)(?:а|ы|е|у|ой|ою))\Z")
PATRO_LAT = re.compile(r"(?:ovich|evich|ovna|evna|ichna)\Z")
SURNAME_CYR = re.compile(r"(?:(?:ов|ев|ёв|ин|ын)(?:а|у|ым|ом|ой|ою|ых|е|га|ка|го|ко|дун|дын|нун|тун|ду|ну|дан|дон|тан|тон|до|то)?|(?:ск|цк)(?:ий|ая|ого|ому|им|ом|ой|ую))\Z")
SURNAME_LAT = re.compile(r"(?:ov|ev|yev|ova|eva|yeva|sky|skiy|skaya)\Z")
CONNECTIVE = re.compile(r"(?:уулу|кызы|uulu|kyzy|kyzi|ulu)\Z", re.IGNORECASE)
POSSESSIVE = re.compile(r"['’]s\Z")


def first_like(t: str) -> bool:
    if t in FIRST:
        return True
    if POSSESSIVE.search(t) and t[:-2] in FIRST:
        return True
    for suf in SUFFIXES:
        if len(t) > len(suf) + 2 and t.endswith(suf):
            stem = t[:-len(suf)]
            if stem in FIRST or stem + "а" in FIRST or stem + "я" in FIRST:
                return True
    return False


def base_form(t: str) -> str:
    if t in FIRST:
        return t
    for suf in SUFFIXES:
        if len(t) > len(suf) + 2 and t.endswith(suf):
            stem = t[:-len(suf)]
            for c in (stem, stem + "а", stem + "я"):
                if c in FIRST:
                    return c
    return t


def name_kind(t: str) -> int:
    """0 = not a name, 2 = looks like a surname, 3 = first name or patronymic."""
    t = POSSESSIVE.sub("", t)
    if t in NOT_NAMES:
        return 0
    cyr = is_cyr(t)
    if first_like(t):
        return 3
    if (PATRO_CYR if cyr else PATRO_LAT).search(t):
        return 3
    if len(t) >= 5 and re.search(r"(?:бек|гүл|гуль|гул|айым)\Z" if cyr else r"(?:bek|gul)\Z", t):
        return 3
    if len(t) >= 5 and (SURNAME_CYR if cyr else SURNAME_LAT).search(t):
        return 2
    return 0


def _words(v: str) -> list[str]:
    return re.findall(js2py(r"\p{L}[\p{L}'’-]*"), v)


def last_word_kind(v: str) -> int:
    w = _words(v)
    return name_kind(w[-1] if w else "")


def first_word_kind(v: str) -> int:
    w = _words(v)
    return name_kind(w[0] if w else "")


# ============================================================================================
# Pattern rules — keep in sync with RULES in safeprompt.html
# ============================================================================================
@dataclass
class Rule:
    type: str
    prio: int
    re: re.Pattern
    group: int = 0
    validate: Optional[Callable[[str], bool]] = None
    refine: Optional[Callable[[str], Optional[str]]] = None
    trim: bool = False


@dataclass
class Span:
    start: int
    end: int
    type: str
    prio: int
    src: str


NB = r"(?<![\p{L}\p{N}_])"
NA = r"(?![\p{L}\p{N}_])"
TOK = r"\p{Lu}\p{Ll}+(?:[-'’]\p{L}\p{Ll}*)*"
HOUSE = r"(?:(?:д\.|дом|үй|№|house|bldg\.?)\s*)?\d+\p{L}?(?:\s*[\/-]\s*\d+\p{L}?)?"
UNIT = r"(?:,?\s*(?:кв\.?|квартира|оф\.?|офис|apt\.?|suite|unit|бөлмө)\s*\d+\p{L}?)?"

RULES = [
    # ---- secrets
    Rule("PRIVATE_KEY", 100, C(r"-----BEGIN[A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END[A-Z0-9 ]*PRIVATE KEY-----")),
    Rule("CONN_STRING", 95, C(r"""\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver|clickhouse|jdbc:[a-z0-9]+):\/\/[^\s'"<>`]+""", "i"), trim=True),
    Rule("API_KEY", 94, C(r"(?<![A-Za-z0-9_-])(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}|A(?:KIA|SIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|[rsp]k_(?:live|test)_[0-9A-Za-z]{20,}|hf_[A-Za-z0-9]{30,}|npm_[A-Za-z0-9]{36}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|\d{8,10}:AA[A-Za-z0-9_-]{33})(?![A-Za-z0-9_-])")),
    Rule("API_KEY", 93, C(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    Rule("API_KEY", 92, C(r"\bBearer\s+([A-Za-z0-9._~+\/-]{16,}=*)"), group=1),
    Rule("PASSWORD", 91, C(r"""(?<![\p{L}\p{N}])[\p{L}\p{N}_.-]*?(?:password|passwd|passphrase|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credentials?|пароль|паролем|сырсөз|пин-?код|pin[_ -]?code)["']?\s*(?:[:=]|=>|:=)\s*["'\x60]?([^\s"'\x60,;]{3,})""", "i"), group=1),
    Rule("PASSWORD", 91, C(r"""(?<![\p{L}\p{N}])(?:password|passphrase|пароль|сырсөз|пин-?код)\s+(?:is|это|—|–|-)\s+["'\x60]?([^\s"'\x60,;]{3,})""", "i"), group=1),
    Rule("PASSWORD", 89, C(r"""(?<![\p{L}\p{N}])(?:password|passphrase|пароль|сырсөз|пин-?код)[^\n:=]{1,40}?[:=]\s*["'\x60]?([^\s"'\x60,;]{3,})""", "i"), group=1),
    Rule("PASSWORD", 90, C(r"""[?&#;](?:access_token|refresh_token|id_token|token|api_?key|key|sig|signature|password|passwd|pass|pwd|secret|client_secret|auth|code)=([^&\s#"'<>]{4,})""", "i"), group=1),
    Rule("PASSWORD", 90, C(r"\b[a-z][a-z0-9+.-]*:\/\/[^\s:@\/]+:([^\s@\/]+)@", "i"), group=1),
    # ---- contact
    Rule("EMAIL", 80, C(r"[\p{L}\p{N}._%+-]+@[\p{L}\p{N}-]+(?:\.[\p{L}\p{N}-]+)*\.\p{L}{2,}")),
    Rule("PHONE", 70, C(r"(?<![\w+])(?:\+\s?996|996|0)[\s()-]*[2-9](?:[\s()-]*\d){8}(?!\d)")),
    Rule("PHONE", 69, C(r"(?<![\w+])\+(?!\s?996)[1-9]\d{0,2}(?:[\s()-]*\d){7,12}(?!\d)")),
    Rule("PHONE", 68, C(r"(?:тел\.?|телефон\p{L}*|моб\.?|phone|tel\.?|mobile|whatsapp|ватсап|telegram|телеграм)\s*[:№#]?\s*(\+?\d[\d\s()-]{5,16}\d)", "i"), group=1),
    # ---- Kyrgyz government IDs
    Rule("PIN", 86, C(r"(?<!\d)[12](?:0[1-9]|[12]\d|3[01])(?:0[1-9]|1[0-2])(?:19|20)\d{2}\d{5}(?!\d)")),
    Rule("TAX_ID", 84, C(r"(?<!\d)0\d{13}(?!\d)")),
    Rule("TAX_ID", 83, C(r"(?:ИНН|INN|TIN|ПИН|PIN|ЖИН|СТИ)\s*[:№#]?\s*(\d{9,14})(?!\d)"), group=1),
    Rule("PASSPORT", 85, C(r"(?<![A-Za-z0-9])(?:ID|AN|AC|AP|PE)\s?\d{7}(?!\d)")),
    Rule("PASSPORT", 84, C(r"(?:[Пп]аспорт\p{L}*|[Pp]assport|ID[- ]?(?:card|карт\p{L}*))(?:\s*(?:серии|series|номер|number|[Nn]o\.?|№|#))?\s*:?\s*([A-ZА-Я]{1,2}\s?\d{6,9})(?!\d)"), group=1),
    Rule("DOB", 82, C(r"(?:дата\s+рождения|д\.\s?р\.|г\.\s?р\.|туулган\s+(?:күнү|жылы|датасы)|date\s+of\s+birth|DOB|born(?:\s+on)?|родил(?:ся|ась))\s*[:\-–—]?\s*(\d{1,2}[./-]\d{1,2}[./-](?:\d{4}|\d{2})|\d{4}-\d{2}-\d{2})(?!\d)", "i"), group=1),
    Rule("PLATE", 80, C(r"(?<![A-Za-z0-9])\d{2}\s?KG\s?\d{3}\s?[A-Z]{3}(?![A-Za-z0-9])")),
    # ---- financial
    Rule("CARD", 78, C(r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])"), validate=card_ok),
    Rule("CARD", 77, C(r"(?:карт\p{L}*|card|кредитк\p{L}*|elcart|visa|mastercard)\s*(?:№|no\.?|#|number|номер)?\s*:?\s*((?:\d[ -]?){15}\d)(?![\d-])", "i"), group=1),
    Rule("IBAN", 77, C(r"(?<![A-Z0-9])[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}(?![A-Z0-9])"), refine=iban_refine),
    Rule("BANK_ACCOUNT", 76, C(r"(?:р\/с|р\/сч|расч[её]тн\p{L}*\s+сч[её]т\p{L}*|лицев\p{L}*\s+сч[её]т\p{L}*|сч[её]т\p{L}*|account(?:\s+(?:no\.?|number|#))?|acct\.?|эсеп\p{L}*)\s*(?:№|no\.?|#)?\s*:?\s*(\d[\d ]{8,30}\d)", "i"), group=1),
    Rule("CRYPTO", 75, C(r"(?<![A-Za-z0-9])(?:bc1[a-z0-9]{25,62}|0x[a-fA-F0-9]{40}|T[1-9A-HJ-NP-Za-km-z]{33}|[13][1-9A-HJ-NP-Za-km-z]{25,34})(?![A-Za-z0-9])"),
         validate=lambda v: v[0] not in "13T" or bool(re.search("[a-z]", v) and re.search("[A-Z]", v) and re.search("[0-9]", v))),
    # ---- addresses & organizations
    Rule("ADDRESS", 66, C(r"(?<![\p{L}\p{N}])(?:\d{1,5}\s+)?\p{Lu}[\p{L}'’.-]+(?:\s+\p{Lu}[\p{L}'’.-]+){0,2}\s+(?:көчөсү|көч\.|проспектиси|бульвары|кичи району|[Ss]treet|[Ss]tr?\.|[Aa]venue|[Aa]ve\.?|[Rr]oad|[Rr]d\.|[Bb]oulevard|[Bb]lvd\.?|[Ll]ane|ул\.|пр\.|пр-т|улица|проспект)(?:\s*,?\s*" + HOUSE + ")?" + UNIT),
         validate=lambda v: bool(re.search("[0-9]", v))),
    Rule("ADDRESS", 65, C(r"(?<![\p{L}])(?:ул\.|улица|пр\.|пр-т|просп\.|проспект|бул\.|б-р|бульвар|пер\.|переулок|мкр\.?|микрорайон|м-н|ж\/м|жилмассив|ж\/к|кв-л|квартал|көч\.)\s*[\p{L}\p{N}\"«»'’ .-]{1,40}?,?\s*" + HOUSE + UNIT, "i")),
    Rule("ORG", 64, C(r"""(?<![\p{L}])(?:ОсОО|ООО|ОАО|ЗАО|ПАО|АО|ОФ|ОО|ЖЧК|ААК|ЖАК|LLC|LLP|JSC|CJSC|Ltd\.?)\s*[«"“„'][^»"”“'\n]{1,60}[»"”“']""")),
    Rule("ORG", 63, C(r"(?<![\p{L}])ИП\s+\p{Lu}\p{Ll}+(?:\s+(?:\p{Lu}\p{Ll}+|\p{Lu}\.\s?(?:\p{Lu}\.)?)){0,2}")),
    Rule("ORG", 62, C(r"(?<![\p{L}\p{N}])\p{Lu}[\p{L}\p{N}&'-]*(?:\s+\p{Lu}[\p{L}\p{N}&'-]*){0,3}\s+(?:LLC|L\.L\.C\.|Ltd\.?|Limited|Inc\.?|Corp\.?|Corporation|GmbH|LLP|PLC|JSC|Co\.)(?![\p{L}])")),
    # ---- network
    Rule("MAC", 61, C(r"(?<![\w:-])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![\w:-])")),
    Rule("IP", 60, C(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)"), validate=ipv4_ok),
    Rule("IP", 60, C(r"(?<![\w:])(?:[A-Fa-f0-9]{0,4}:){2,8}[A-Fa-f0-9]{0,4}(?![\w:])"), validate=ipv6ok),
    # ---- names with strong structure
    Rule("PERSON", 57, C(NB + TOK + r"[ \t]+(?:уулу|кызы|uulu|kyzy|kyzi|ulu)(?:[ \t]+" + TOK + ")?" + NA)),
    Rule("PERSON", 56, C(NB + r"\p{Lu}\.[ \t]?\p{Lu}\.[ \t]?" + TOK + NA)),
    Rule("PERSON", 56, C(NB + TOK + r"[ \t]+\p{Lu}\.[ \t]?\p{Lu}\.")),
    Rule("PERSON", 54, C(NB + r"\p{Lu}\.[ \t]?" + TOK + NA), validate=lambda v: last_word_kind(v) > 0),
    Rule("PERSON", 54, C(NB + TOK + r"[ \t]+\p{Lu}\.(?![\p{L}])"), validate=lambda v: first_word_kind(v) > 0),
    Rule("PERSON", 54, C(r"(?<![\p{L}])(?:Mr|Mrs|Ms|Mx|Dr|Prof|г-н|г-жа|господин|госпожа|гражданин|гражданка)\.?[ \t]+(" + TOK + r"(?:[ \t]+" + TOK + r")?)"), group=1),
    Rule("PERSON", 54, C(NB + "(" + TOK + r")[ \t]+(?:байке|эже|эжеке|агай|апа|ата|мырза|айым)" + NA), group=1),
    # ---- catch-all for unknown tokens / keys
    Rule("SECRET", 30, C(r"(?<![A-Za-z0-9+\/_=-])[A-Za-z0-9+\/_-]{24,}={0,2}(?![A-Za-z0-9+\/_=-])"), validate=secret_ok),
]


def run_rule(rule: Rule, text: str, out: list[Span], src: str = "rule"):
    for m in rule.re.finditer(text):
        if m.end() == m.start():
            continue
        if rule.group:
            if m.start(rule.group) < 0:
                continue
            s, e = m.span(rule.group)
        else:
            s, e = m.span()
        v = text[s:e]
        if rule.trim:
            t = re.sub(r"""[.,;:!?)\]}'"»]+\Z""", "", v)
            e -= len(v) - len(t)
            v = t
        if rule.type == "PASSWORD":  # a sentence-final "." is not part of the password
            t = re.sub(r"[.)\]]+\Z", "", v)
            e -= len(v) - len(t)
            v = t
            if len(v) < 3:
                continue
        if rule.refine:
            r = rule.refine(v)
            if not r:
                continue
            e = s + len(r)
            v = r
        if rule.validate and not rule.validate(v):
            continue
        s += len(v) - len(v.lstrip())
        e -= len(v) - len(v.rstrip())
        if e > s:
            out.append(Span(s, e, rule.type, rule.prio, src))


# ============================================================================================
# Domains & links: hide the part of a site name that says whose it is, keep the generic parts:
# api.acme.kg -> api.[DOMAIN_1], acme.atlassian.net -> [DOMAIN_2].atlassian.net, acme.mail.ru -> [DOMAIN_3].mail.ru.
# Well-known public sites are left alone. Outside links only real endings count (acme.kg, acme.com), so README.md /
# main.py / user.name stay; inside a link (https://..., www....) any ending does.
# ============================================================================================
TLDS = set("""
    com net org info biz io ai app dev me co tv xyz online site store shop tech cloud pro media news asia local
    internal lan corp intranet academy agency cafe capital club company consulting digital education engineering
    estate expert finance foundation gallery gmbh guru holdings inc institute international lat legal limited llc ltd
    management marketing mobi moscow ninja partners photography pizza productions properties realty rentals
    restaurant reviews rocks salon science software solutions studio technology tips today tours toys travel
    university uno vip vision website ac ad ae af ag al ao ar au aw ax az ba bb bd bf bg bh bi bj bn bo br bs bt bw
    by ca cd cf cg ch ci ck cl cm cn cr cu cv cw cx cy cz de dj dk dm dz ec ee eg er es et eu fi fj fk fm fo fr ga gb
    ge gf gg gh gi gl gm gn gp gq gr gt gu gw gy hk hn hr ht hu ie il iq ir je jm jo jp ke kg kh ki km kn kp kr kw ky
    kz la lb lc li lk lr ls lt lu lv ly ma mc mg mh mn mp mq mr mt mu mv mw mx mz na nc ne nf ng ni nl np nr nu nz om
    pa pe pf pg ph pk pr pt pw qa ro ru rw sa sb sc sd se sg si sk sl sm sn sr ss st su sv sx sy sz tc td tg th tj tk
    tl tm tn tr tt tw tz ua ug uk us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw кг рф рус москва онлайн сайт орг
    ком дети
""".split())
RE_HOST = C(r"(?<![\p{L}\p{N}_.$-])(?:[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,61}[\p{L}\p{N}])?\.)+\p{Ll}{2,24}(?![\p{L}\p{N}_-]|\.[\p{L}\p{N}]|\s*\()")
RE_URL_CTX = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://(?:[^\s/@]*@)?\Z")
RE_URL_BARE = C(r"\b[A-Za-z][A-Za-z0-9+.-]*:\/\/(?:[^\s\/@:]+(?::[^\s\/@]*)?@)?([A-Za-z0-9](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?)(?=:\d|[\/?#\s]|$)")
COMMON_DOMAINS = set("""
    youtube.com youtu.be gmail.com googleapis.com gstatic.com ya.ru mail.ru vk.com ok.ru rambler.ru list.ru bk.ru
    inbox.ru live.com outlook.com office.com hotmail.com msn.com bing.com azure.com icloud.com facebook.com fb.com
    instagram.com whatsapp.com wa.me telegram.org t.me telegram.me x.com twitter.com tiktok.com threads.net
    linkedin.com reddit.com wikimedia.org github.com githubusercontent.com gitlab.com bitbucket.org codeberg.org
    stackoverflow.com stackexchange.com npmjs.com pypi.org python.org docker.com socket.io openai.com chatgpt.com
    anthropic.com claude.ai claude.com huggingface.co perplexity.ai cloudflare.com zoom.us skype.com discord.com
    discord.gg medium.com dev.to habr.com ozon.ru wildberries.ru avito.ru hh.ru hh.kg aliexpress.com alibaba.com
    ebay.com paypal.com netflix.com spotify.com dropbox.com notion.so figma.com canva.com behance.net dribbble.com
    pinterest.com twitch.tv soundcloud.com patreon.com boosty.to codepen.io kaggle.com leetcode.com bit.ly goo.gl
    example.com example.org example.net w3.org mozilla.org kaspi.kz lalafo.kg house.kg kloop.kg 24.kg akipress.org
    akipress.com kaktus.media knews.kg vesti.kg azattyk.org sputnik.kg kabar.kg elcat.kg namba.kg tunduk.kg mbank.kg
    optimabank.kg demirbank.kg bakai.kg kicb.net rsk.kg ab.kg aiylbank.kg kompanion.kg nbkr.kg megacom.kg beeline.kg
    nur.kg o.kg gosuslugi.ru nalog.ru
""".split())
COMMON_BRAND = re.compile(r"(?:google|yandex|amazon|apple|microsoft|wikipedia|2gis)\.")
# shared hosting / SaaS: the first label is the customer (acme.atlassian.net), the rest is generic
PLATFORMS = """
    atlassian.net slack.com zendesk.com freshdesk.com salesforce.com force.com sharepoint.com onmicrosoft.com
    azurewebsites.net cloudapp.net amazonaws.com cloudfront.net herokuapp.com vercel.app netlify.app github.io
    gitlab.io pages.dev workers.dev web.app firebaseapp.com appspot.com blogspot.com wordpress.com wixsite.com
    webflow.io tilda.ws myshopify.com notion.site readthedocs.io bitrix24.ru bitrix24.kz bitrix24.kg bitrix24.com
    amocrm.ru amocrm.com kommo.com okta.com auth0.com ngrok.io ngrok.app ngrok-free.app onrender.com fly.dev
    railway.app supabase.co
    narod.ru ucoz.ru livejournal.com tumblr.com substack.com
""".split()
GENERIC_LABELS = set("""
    www m mobile mail webmail smtp imap pop mx ns dns api app apps web portal admin panel dashboard cabinet lk my
    account accounts auth sso login id oauth vpn remote gw gateway proxy cdn static assets img images media files
    upload download storage backup git gitlab svn jira confluence wiki docs help support status blog news shop store
    pay billing crm erp hr intranet internal corp office owa exchange autodiscover ftp sftp db sql mysql postgres
    redis mongo elastic kibana grafana prometheus sentry jenkins ci build registry docker k8s kube monitor monitoring
    metrics logs dev develop staging stage stg test testing qa uat demo sandbox beta alpha preview prod production
    live old new v en ru ky kg kz uz eu us de int ext srv server host node s3 cloud maps drive calendar meet
    translate colab research scholar play console photos developers developer gist raw music studio chat platform
    learn aws market disk taxi eda passport practicum direct metrika keep forms sheets slides desktop business ads
    analytics search video groups myaccount takeout firebase fonts books trends lens classroom script chrome addons
    community forum careers jobs about open online ib ibank bank cards education partners pages objects avatars gists
    codeload uploads dzen zen
""".split())
# code, not sites: this.store.x, logger.info, config.local, myObj.info
CODE_STRICT = set("""
    this self that window document obj req res ctx props state os sys console logger log logging process module
    exports np pd plt tf torch math json re str dict list kwargs args opts options params env el elem e err error cls
""".split())
CODE_WORDS = set("""
    app api item data config settings model user request response event store router client server db root parent
    child node
""".split())
SLD = {"com", "org", "net", "edu", "gov", "mil", "info", "biz", "co", "ac", "or", "ne", "go"}
RE_TLD_END = C(r"\.\p{Ll}{2,24}\Z")
RE_LOWER_UPPER = C(r"\p{Ll}+\p{Lu}")


def generic_label(l: str) -> bool:
    return bool(re.fullmatch(r"[a-z]{2}-[a-z]+-[0-9]+", l)) or l in GENERIC_LABELS or re.sub(r"-?[0-9]+\Z", "", l) in GENERIC_LABELS


def host_spans(labels: list[str], start: int, out: list[Span]):
    n, host = len(labels), ".".join(labels)
    pos, p = [], start
    for l in labels:
        pos.append(p)
        p += len(l) + 1

    def add(i, j):
        out.append(Span(pos[i], pos[j] + len(labels[j]), "DOMAIN", 59, "rule"))

    def hide_own(k, langs):  # acme.s3.amazonaws.com -> [DOMAIN_1].s3.amazonaws.com
        own = [i for i in range(k) if not generic_label(labels[i]) and not (langs and re.fullmatch(r"[a-z]{2}", labels[i]))]
        if own:
            add(own[0], own[-1])

    plat = next((x for x in PLATFORMS if host == x or host.endswith("." + x)), None)
    if plat:
        return hide_own(n - len(plat.split(".")), False)
    sl = 2 if labels[n - 2] in SLD and len(labels[n - 1]) == 2 else 1  # acme.com.kg: "com.kg" is the suffix
    r = n - sl - 1
    if r < 0 or labels[n - sl] == "gov":
        return
    reg = ".".join(labels[r:])
    if reg in COMMON_DOMAINS or COMMON_BRAND.match(reg):  # en.wikipedia.org stays, acme.mail.ru doesn't
        return hide_own(r, True)
    i = next((k for k in range(r) if not generic_label(labels[k])), r)
    add(i, n - 1)


def detect_domains(text: str, out: list[Span]):
    for m in RE_HOST.finditer(text):
        labels = m.group().lower().split(".")
        n = len(labels)
        link = labels[0] == "www" or bool(RE_URL_CTX.search(text[max(0, m.start() - 300):m.start()]))
        if not link:
            if labels[-1] not in TLDS or all(re.fullmatch(r"[0-9]+", l) for l in labels[:-1]):
                continue
            if labels[0] in CODE_STRICT or (n == 2 and (labels[0] in CODE_WORDS or RE_LOWER_UPPER.match(m.group()))):
                continue
        host_spans(labels, m.start(), out)
    for m in RE_URL_BARE.finditer(text):  # http://acme-db01:5432 - internal machine names without a dot
        l = m.group(1).lower()
        if l != "localhost" and not generic_label(l) and not re.fullmatch(r"[0-9]+", l):
            out.append(Span(m.start(1), m.end(1), "DOMAIN", 59, "rule"))


# Account names in link paths: github.com/[ACCOUNT_1]/repo, t.me/[ACCOUNT_2], linkedin.com/in/[ACCOUNT_3],
# site.kg/users/[ACCOUNT_4], medium.com/@[ACCOUNT_5]; Google Docs/Drive file ids too.
RE_LINK = C(r"(?<![\p{L}\p{N}_.$@\/-])(?:[A-Za-z][A-Za-z0-9+.-]*:\/\/)?((?:[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,61}[\p{L}\p{N}])?\.)+\p{L}{2,24})(?::\d+)?(\/[^\s\"'<>()\[\]{}|\\^`]*)")
ACCOUNT_SITES = set("""
    github.com gitlab.com bitbucket.org codeberg.org gitee.com gist.github.com raw.githubusercontent.com
    huggingface.co t.me telegram.me instagram.com facebook.com fb.com x.com twitter.com tiktok.com threads.net vk.com
    ok.ru medium.com youtube.com linkedin.com behance.net dribbble.com pinterest.com twitch.tv soundcloud.com
    patreon.com boosty.to dev.to codepen.io kaggle.com leetcode.com habr.com hh.ru hh.kg reddit.com stackoverflow.com
    wa.me
""".split())
# here the first path segment is not an account (youtube.com/watch, linkedin.com/feed): only /@name, /in/name ... count
PREFIX_ONLY = set("""
    linkedin.com youtube.com habr.com hh.ru hh.kg reddit.com stackoverflow.com leetcode.com
""".split())
SITE_PREFIX = set("""
    in company school pub orgs org groups sponsors channel c s joinchat resume
""".split())
ANY_PREFIX = set("""
    users user u profile profiles people member members author authors employee employees staff
""".split())
RESERVED_SEG = set("""
    about help explore settings login signup register search hashtag tag tags topics trending p reel reels stories
    watch results feed home i intent share sharer status marketplace features pricing enterprise collections
    notifications issues pulls new apps site security codespaces readme blog docs legal privacy terms jobs careers
    events pages shorts playlist embed live hub r addstickers proxy login.php profile.php
""".split())
RE_LANG_SEG = re.compile(r"(?:ru|en|ky|kk|uz|de|fr|es)\Z")


def detect_link_accounts(text: str, out: list[Span]):
    for m in RE_LINK.finditer(text):
        host = re.sub(r"\A(?:www|m|mobile)\.", "", m.group(1).lower())
        path = re.sub(r"[.,;:!?'’»]+\Z", "", re.split(r"[?#]", m.group(2))[0])
        parts, p = [], m.start(2)
        for s in path.split("/"):
            if s:
                parts.append((s, p))
            p += len(s) + 1

        def add(x, y=None, skip=0, typ="ACCOUNT"):
            y = y or x
            # beats DOMAIN (instagram.com/acme.kg.shop) and CRYPTO (Drive ids can look like wallet addresses)
            out.append(Span(x[1] + skip, y[1] + len(y[0]), typ, 79 if typ == "SECRET" else 60, "rule"))

        def after(i):  # the segment after "users/": stackoverflow.com/users/123/aibek hides "123/aibek"
            if i + 1 >= len(parts):
                return
            x = parts[i + 1]
            add(x, parts[i + 2] if re.fullmatch(r"[0-9]+", x[0]) and i + 2 < len(parts) else x)

        if host in ("docs.google.com", "drive.google.com"):
            i = next((k for k, x in enumerate(parts) if x[0] in ("d", "folders")), -1)
            if i >= 0 and i + 1 < len(parts):
                add(parts[i + 1], typ="SECRET")
            continue
        if host in ACCOUNT_SITES:
            k = 0
            while k < len(parts) - 1 and RE_LANG_SEG.match(parts[k][0]):
                k += 1
            if k < len(parts):
                x = parts[k]
                lw = x[0].lower()
                if re.match(r"[@+].", x[0]):
                    add(x, skip=1)
                    continue
                if lw in SITE_PREFIX or lw in ANY_PREFIX:
                    after(k)
                    continue
                if host not in PREFIX_ONLY and lw not in RESERVED_SEG:
                    add(x)
                    continue
        for i, x in enumerate(parts):  # any site: /@name, /~name, /users/name
            if re.match(r"[@~].", x[0]):
                add(x, skip=1)
                break
            if x[0].lower() in ANY_PREFIX and i + 1 < len(parts):
                after(i)
                break


RE_CAPSEQ = C(NB + TOK + r"(?:[ \t]+" + TOK + r"){0,3}" + NA)
RE_TOKEN = C(TOK)
RE_SENT_START = re.compile(r"(?:^|[.!?…]\s*|\n\s*)\Z")


def detect_name_runs(text: str, out: list[Span]):
    for m in RE_CAPSEQ.finditer(text):
        toks = [{"s": m.start() + t.start(), "e": m.start() + t.end(), "w": t.group(), "k": name_kind(t.group())}
                for t in RE_TOKEN.finditer(m.group())]
        for i, x in enumerate(toks):
            if x["k"] != 2:
                continue
            L = toks[i - 1] if i > 0 else None
            R = toks[i + 1] if i + 1 < len(toks) else None
            if L and not L["k"] and L["w"] not in NOT_NAMES and not RE_SENT_START.search(text[max(0, L["s"] - 4):L["s"]]):
                L["k"] = 1
            if R and not R["k"] and R["w"] not in NOT_NAMES:
                R["k"] = 1
        i = 0
        while i < len(toks):
            if not toks[i]["k"]:
                i += 1
                continue
            j = i
            while j + 1 < len(toks) and toks[j + 1]["k"]:
                j += 1
            if toks[j]["k"] == 3 and toks[j]["w"] in FIRST and j + 1 < len(toks) and toks[j + 1]["w"] not in NOT_NAMES:
                j += 1
            run = toks[i:j + 1]
            patro = any(PATRO_CYR.search(x["w"]) or PATRO_LAT.search(x["w"]) for x in run)
            end = run[-1]["e"] - (2 if POSSESSIVE.search(run[-1]["w"]) else 0)
            if any(x["k"] == 3 for x in run) or (len(run) >= 2 and any(x["k"] == 2 for x in run)):
                out.append(Span(run[0]["s"], end, "PERSON", 56 if patro else 50, "names"))
            i = j + 1


def mention_of(w: str, t: str) -> bool:
    """Is word w (lowercase) a mention of known name word t? Same word in either script (Евгений ~ Yevgeny),
    or an inflected form (Айбек -> Айбекке, Садырова -> Садыровой)."""
    if skel(w) == skel(t):
        return True
    for stem in (t, t[:-1]):
        if len(stem) >= 3 and w.startswith(stem) and w[len(stem):] in SUFFIXES:
            return True
    return False


RE_WORD = C(NB + TOK + NA)


def propagate_names(text: str, spans: list[Span]):
    known = []
    for s in spans:
        if s.type != "PERSON":
            continue
        for w in text[s.start:s.end].split():
            t = POSSESSIVE.sub("", w)
            if len(t) < 3 or "." in t or CONNECTIVE.match(t) or not t[0].isupper() or t.lower() in known:
                continue
            known.append(t.lower())
    if not known:
        return
    found = []
    for m in RE_WORD.finditer(text):
        w = POSSESSIVE.sub("", m.group())
        if len(w) < 3 or w in NOT_NAMES:
            continue
        if any(mention_of(w.lower(), t) for t in known):
            found.append(Span(m.start(), m.start() + len(w), "PERSON", 48, "propagated"))
    for s in found:  # "Yevgeny Kim": neighbouring mentions become one span
        last = spans[-1] if spans else None
        if last and last.src == "propagated" and re.fullmatch(r"[ \t]+", text[last.end:s.start]):
            last.end = s.end
        else:
            spans.append(s)


# ============================================================================================
# Lists
# ============================================================================================
DEFAULT_ALLOW = "Kyrgyzstan\nKyrgyz Republic\nКыргызстан\nКыргызская Республика\nКыргыз Республикасы\nКиргизия\n"


def parse_list(text: str) -> list[tuple[str, str]]:
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.fullmatch(r"([A-Z_]+)\s*:\s*(.+)", line)
        out.append((m.group(1), m.group(2).strip()) if m and m.group(1) in TYPES else ("CUSTOM", line))
    return out


def term_regex(term: str) -> re.Pattern:
    src = r"\s+".join(re.escape(p) for p in term.split())
    if is_cyr(term) and term[-1].isalpha():
        suffix = f"(?:{SUFFIX_RE})?"
    elif re.search(r"[A-Za-z]\Z", term):
        suffix = r"(?:['’]s)?"
    else:
        suffix = ""
    pre = NB if (term[0].isalnum() or term[0] == "_") else ""
    post = NA if (term[-1].isalnum() or term[-1] == "_") else ""
    return C(pre + src + suffix + post, "i")


# ============================================================================================
# Detection pipeline
# ============================================================================================
NER_PRIO = {"PERSON": 55, "ORG": 47, "LOCATION": 40}
ORG_CUE = re.compile(js2py(r"(?:компани\p{L}*|фирм\p{L}*|организаци\p{L}*|банк\p{L}*|ОсОО|ООО|ЖЧК|компаниясы\p{L}*|company|firm|bank|employer)\s*[«\"“]?") + r"\Z", re.IGNORECASE)


def detect(text: str, deny=(), allow=(), ner=None) -> list[Span]:
    spans: list[Span] = []
    for r in RULES:
        run_rule(r, text, spans)
    detect_domains(text, spans)
    detect_link_accounts(text, spans)
    detect_name_runs(text, spans)
    for typ, term in deny:
        run_rule(Rule(typ, 99, term_regex(term)), text, spans, "list")
    if ner is not None:
        for x in ner.entities(text, utf16=False):
            if x["label"] in NER_PRIO:
                typ = "ORG" if x["label"] == "PERSON" and ORG_CUE.search(text[max(0, x["start"] - 30):x["start"]]) else x["label"]
                spans.append(Span(x["start"], x["end"], typ, NER_PRIO[typ], "ai"))
    propagate_names(text, spans)
    allow_set = {t.lower() for _, t in allow}
    allow_ranges = [m.span() for _, t in allow for m in term_regex(t).finditer(text)]
    return [s for s in spans if s.prio >= 99 or (text[s.start:s.end].lower() not in allow_set
            and not any(s.start >= a and s.end <= b for a, b in allow_ranges))]


def resolve(spans: list) -> list:
    kept = []
    for s in sorted(spans, key=lambda s: (-s.prio, -(s.end - s.start), s.start)):
        if not any(s.start < k.end and k.start < s.end for k in kept):
            kept.append(s)
    return sorted(kept, key=lambda s: s.start)


# ============================================================================================
# Entities & fake values
# ============================================================================================

def norm(typ: str, v: str) -> str:
    if typ == "PHONE":
        d = re.sub(r"\D", "", v)
        return "0" + d[3:] if d.startswith("996") and len(d) == 12 else d
    if typ in ("CARD", "PIN", "TAX_ID", "BANK_ACCOUNT", "IBAN", "PASSPORT", "PLATE"):
        return re.sub(r"[\s-]", "", v).upper()
    return POSSESSIVE.sub("", re.sub(r"\s+", " ", v.lower())).strip()


def person_tokens(v: str) -> list[str]:
    toks = [re.sub(r"[.,]\Z", "", POSSESSIVE.sub("", t)) for t in v.lower().split()]
    return [t for t in toks if len(t) >= 3 and "." not in t and not CONNECTIVE.match(t)]


# Cyrillic and Latin spellings compare equal: Айбек ~ Aibek ~ Aybek, Жылдыз ~ Zhyldyz ~ Jyldyz, Чынгыз ~ Chyngyz
TRANSLIT = {"а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "е": "e", "ё": "io", "ж": "j", "з": "z", "и": "i", "й": "i",
            "к": "k", "л": "l", "м": "m", "н": "n", "ң": "n", "о": "o", "ө": "o", "п": "p", "р": "r", "с": "s", "т": "t",
            "у": "u", "ү": "u", "ф": "f", "х": "h", "ц": "ts", "ч": "ch", "ш": "sh", "щ": "sh", "ъ": "", "ы": "i", "ь": "",
            "э": "e", "ю": "iu", "я": "ia", "і": "i", "ғ": "g", "қ": "k", "ұ": "u", "һ": "h", "ә": "a"}


def skel(t: str) -> str:
    s = "".join(TRANSLIT.get(c, c) for c in t.lower())
    s = "".join(c for c in unicodedata.normalize("NFD", s) if not unicodedata.category(c).startswith("M"))
    s = re.sub(r"dzh|dj|zh", "j", s.replace("x", "ks")).replace("kh", "h")
    s = re.sub(r"^ye", "e", s).replace("y", "i")
    return re.sub(r"(.)\1+", r"\1", s)


def tok_eq(a: str, b: str) -> bool:
    if a == b:
        return True
    a, b = skel(a), skel(b)
    if a == b:
        return True
    mn = min(len(a), len(b))
    if mn < 4:
        return False
    # same stem, differing only by grammatical endings: Айбек/Айбекке, Динара/Динару, Садырова/Садыровой (not Бакыт/Бакытбек)
    p = 0
    while p < mn and a[p] == b[p]:
        p += 1
    return p >= mn - 1 and all(r in ("", "s") or r in SUFFIX_SKEL for r in (a[p:], b[p:]))


SUFFIX_SKEL = {skel(x) for x in SUFFIXES}


M32 = 0xFFFFFFFF


def fnv(s: str) -> int:
    h = 2166136261
    for ch in s:
        h = ((h ^ ord(ch)) * 16777619) & M32
    return h


def rng(seed: int):
    state = [seed & M32]

    def nxt() -> float:
        s = (state[0] + 0x6D2B79F5) & M32
        state[0] = s
        t = ((s ^ (s >> 15)) * (1 | s)) & M32
        t = ((t + (((t ^ (t >> 7)) * (61 | t)) & M32)) & M32) ^ t
        return ((t ^ (t >> 14)) & M32) / 4294967296
    return nxt


CYR_UP = "АБВГДЕЖЗИКЛМНОПРСТУФХЧШЭЮЯ"
CYR_LO = CYR_UP.lower()


def shape_fake(v: str, seed: int, keep: int = 0) -> str:
    r = rng(seed)
    out = [v[:keep]]
    for c in v[keep:]:
        def pick(s):
            return s[math.floor(r() * len(s))]
        if "0" <= c <= "9":
            out.append(pick("0123456789"))
        elif "A" <= c <= "Z":
            out.append(pick("ABCDEFGHIJKLMNOPQRSTUVWXYZ"))
        elif "a" <= c <= "z":
            out.append(pick("abcdefghijklmnopqrstuvwxyz"))
        elif c.isupper():
            out.append(pick(CYR_UP))
        elif c.islower():
            out.append(pick(CYR_LO))
        else:
            out.append(c)
    return "".join(out)


POOL = {
    "latFirst": ["Alex", "Jordan", "Taylor", "Morgan", "Casey", "Riley", "Jamie", "Avery", "Quinn", "Robin", "Sam", "Kim"],
    "latLast": ["Carter", "Bennett", "Hayes", "Foster", "Reed", "Parker", "Ellis", "Brooks", "Wells", "Grant", "Lane", "Shaw"],
    "cyrFirst": ["Тимур", "Арман", "Данияр", "Эрик", "Самат", "Аскар", "Бекжан", "Элдос", "Айдана", "Камила", "Сабина", "Алия"],
    "cyrLast": ["Касымов", "Токтосунов", "Сарыбаев", "Иманалиев", "Жумабеков", "Абдыкеримов", "Мамытов", "Орозбаев", "Турдубаев", "Кенжебаев", "Байзаков", "Чотонов"],
    "latOrg": ["Northwind LLC", "Contoso Ltd", "Fabrikam Inc", "Tailspin LLC", "Litware Ltd", "Adatum Corp", "Proseware Inc", "Woodgrove Ltd"],
    "cyrOrg": ["ОсОО «Альфа Трейд»", "ОсОО «Бета Групп»", "ОсОО «Гамма Сервис»", "ОсОО «Дельта Плюс»", "ОсОО «Сигма Строй»", "ОсОО «Омега Логистик»", "ОсОО «Каппа Агро»", "ОсОО «Зета Финанс»"],
    "latLoc": ["Springfield", "Riverton", "Lakewood", "Fairview", "Greenville", "Madison"],
    "cyrLoc": ["Ак-Суу", "Кара-Таш", "Жаңы-Жер", "Сары-Булак", "Таш-Дөбө", "Кок-Жар"],
}


def _cyc(arr, i):
    return arr[i % len(arr)] + (f" {i // len(arr) + 1}" if i >= len(arr) else "")


def make_fake(typ: str, n: int, orig: str, k: int) -> str:
    i, cyr, seed = n - 1 + k * 7, is_cyr(orig), fnv(f"{typ}{n}:{k}")
    if typ == "PERSON":
        words = [w for w in orig.split() if not CONNECTIVE.match(w) and "." not in w]
        F, L = (POOL["cyrFirst"], POOL["cyrLast"]) if cyr else (POOL["latFirst"], POOL["latLast"])
        first, last = F[i % len(F)], L[(i + i // len(F)) % len(L)]
        if len(words) <= 1:
            return last if name_kind(words[0] if words else "") == 2 else first
        return f"{last} {first}" if name_kind(words[0]) == 2 else f"{first} {last}"
    if typ == "ORG":
        return _cyc(POOL["cyrOrg" if cyr else "latOrg"], i)
    if typ == "LOCATION":
        return _cyc(POOL["cyrLoc" if cyr else "latLoc"], i)
    if typ == "ADDRESS":
        return f"ул. Примерная, {n + k * 50}" if cyr else f"{n + k * 50} Example Street"
    if typ == "EMAIL":
        return f"user{n + k * 100}@example.com"
    if typ == "ACCOUNT":
        return f"account{n + k * 100}"
    if typ == "DOMAIN":
        return f"site{n + k * 100}.example" if RE_TLD_END.search(orig.lower()) else f"site{n + k * 100}"
    if typ == "PHONE":
        return f"+996 700 100 {(n + k * 100) % 1000:03d}"
    if typ == "PIN":
        return f"20101199000{(n + k * 100) % 1000:03d}"
    if typ == "TAX_ID":
        return f"0000000000{(n + k * 100) % 10000:04d}"
    if typ == "PASSPORT":
        return f"ID{9000000 + n + k * 100}"
    if typ == "DOB":
        return f"{1 + i % 28:02d}.01.1990"
    if typ == "PLATE":
        return f"01 KG {(n + k * 100) % 1000:03d} AAA"
    if typ == "CARD":
        base = f"400000000000{(n + k * 100) % 1000:03d}"
        for d in range(10):
            if luhn(base + str(d)):
                return re.sub(r"(\d{4})(?=\d)", r"\1 ", base + str(d))
        return base + "0"
    if typ == "IP":
        return f"fd00::{n + k * 100:x}" if ":" in orig else f"10.0.0.{(n + k * 100) % 255}"
    if typ == "MAC":
        return f"02:00:00:00:00:{(n + k * 100) % 256:02x}"
    if typ == "CUSTOM":
        return f"[{TAG['CUSTOM']}_{n}]"
    if typ == "PRIVATE_KEY":
        lines = orig.split("\n")
        return "\n".join([lines[0], shape_fake("\n".join(lines[1:-1]), seed), lines[-1]])
    m = re.match(r"(?:sk-ant-|sk-proj-|sk-|AKIA|ASIA|gh[pousr]_|github_pat_|glpat-|xox[a-z]-|AIza|hf_|npm_|eyJ|0x|bc1|[a-z][a-z0-9+.]*://)", orig)
    return shape_fake(orig, seed, len(m.group()) if m else 0)


def person_tok_map(fake: str, value: str) -> list[tuple[str, str]]:
    """Fake first name <-> real first name, fake surname <-> real surname (orders and word counts may differ)."""
    fw = fake.split(" ")
    if len(fw) < 2:
        return []
    ow = [POSSESSIVE.sub("", w) for w in value.split() if not CONNECTIVE.match(w) and "." not in w]

    def is_patro(w):
        return bool(PATRO_CYR.search(w) or PATRO_LAT.search(w))
    first_tok = next((w for w in ow if first_like(w) and not is_patro(w)), None)
    last_tok = (next((w for w in ow if w != first_tok and name_kind(w) == 2), None)
                or next((w for w in ow if w != first_tok and not is_patro(w)), None))
    out = []
    for f in fw:
        is_first = f in POOL["cyrFirst"] or f in POOL["latFirst"]
        o = first_tok if is_first else last_tok
        if o:
            out.append((f, base_form(o) if is_first else o))
    return out


def script_of(v: str) -> str:
    return "cyr" if is_cyr(v) else "lat"


@dataclass
class Entity:
    key: str
    type: str
    n: int
    placeholder: str
    aliases: set
    tokens: list
    # one spelling per script: {"cyr": {"original", "fake", "tokMap"}, "lat": {...}}
    variants: dict

    @property
    def original(self) -> str:
        return next(iter(self.variants.values()))["original"]

    def pick_variant(self, text: str, s: int, e: int) -> dict:
        """Spelling to put back for a placeholder: the one matching the script of the surrounding text."""
        if len(self.variants) == 1:
            return next(iter(self.variants.values()))
        def count(ctx):  # lowercase Latin only: ignores TAG_1 placeholders
            return sum(1 for ch in ctx if is_cyr(ch)), len(re.findall("[a-z]", ctx))
        ls = text.rfind("\n", 0, s) + 1
        le = text.find("\n", e)
        cyr, lat = count(text[ls:s] + " " + text[e:le if le >= 0 else len(text)])  # same line first
        if not cyr and not lat:
            cyr, lat = count(text[max(0, s - 200):s] + " " + text[e:e + 200])
        return self.variants.get("cyr" if cyr >= lat else "lat") or next(iter(self.variants.values()))

    def to_json(self):
        return {"placeholder": self.placeholder, "type": self.type, "n": self.n, "original": self.original,
                "variants": {k: {"original": v["original"], "fake": v["fake"], "tokMap": [list(p) for p in v["tokMap"]]}
                             for k, v in self.variants.items()},
                "key": self.key, "aliases": sorted(self.aliases), "tokens": self.tokens}

    @classmethod
    def from_json(cls, d):
        if "variants" in d:
            variants = {k: {"original": v["original"], "fake": v.get("fake", ""), "tokMap": [tuple(p) for p in v.get("tokMap", [])]}
                        for k, v in d["variants"].items()}
        else:  # maps written by the first CLI version
            variants = {script_of(d["original"]): {"original": d["original"], "fake": d.get("fake", ""),
                                                   "tokMap": [tuple(p) for p in d.get("tokMap", [])]}}
        return cls(key=d["key"], type=d["type"], n=d["n"], placeholder=d["placeholder"],
                   aliases=set(d.get("aliases", [d["key"]])), tokens=list(d.get("tokens", [])), variants=variants)


class Session:
    """Entity registry. Persisted to the map file so numbering stays stable across runs."""

    def __init__(self):
        self.entities: list[Entity] = []
        self.counters: dict[str, int] = {}

    @classmethod
    def load(cls, path: Path) -> "Session":
        s = cls()
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            s.entities = [Entity.from_json(d) for d in data.get("entities", [])]
            for e in s.entities:
                s.counters[e.type] = max(s.counters.get(e.type, 0), e.n)
        return s

    def save(self, path: Path):
        data = {"tool": "SafePrompt", "version": 1,
                "warning": "Contains your ORIGINAL sensitive values. Keep private; delete when done.",
                "entities": [e.to_json() for e in self.entities]}
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, path)

    def _link_person(self, tokens: list[str]) -> Optional[Entity]:
        if not tokens:
            return None
        persons = [e for e in self.entities if e.type == "PERSON" and e.tokens]
        sub = [e for e in persons if all(any(tok_eq(t, u) for u in e.tokens) for t in tokens)]
        if len(sub) == 1:
            return sub[0]
        if len(sub) > 1:
            return None
        sup = [e for e in persons if all(any(tok_eq(t, u) for t in tokens) for u in e.tokens)]
        if len(sup) == 1:
            for t in tokens:
                if not any(tok_eq(t, u) for u in sup[0].tokens):
                    sup[0].tokens.append(t)
            return sup[0]
        return None

    def entity_for(self, typ: str, value: str, text: str) -> Entity:
        key = f"{typ}|{norm(typ, value)}"
        e = next((x for x in self.entities if key in x.aliases), None)
        if e is None and typ == "PERSON":
            e = self._link_person(person_tokens(value))
        if e is None:
            n = self.counters.get(typ, 0) + 1
            self.counters[typ] = n
            e = Entity(key=key, type=typ, n=n, placeholder=f"[{TAG.get(typ, typ)}_{n}]", aliases=set(),
                       tokens=person_tokens(value) if typ == "PERSON" else [], variants={})
            self.entities.append(e)
        # "Айбек Асанов" and "Aibek Asanov" share [PERSON_1] but keep their own fake value and restore form
        sc = script_of(value)
        if sc not in e.variants:
            fake = ""
            for k in range(20):
                f = make_fake(typ, e.n, value, k)
                if f not in text and not any(v["fake"] == f for x in self.entities for v in x.variants.values()):
                    fake = f
                    break
            fake = fake or e.placeholder
            e.variants[sc] = {"original": value, "fake": fake,
                              "tokMap": person_tok_map(fake, value) if typ == "PERSON" else []}  # "Тимурке" -> "Айбекке"
        e.aliases.add(key)
        return e


@dataclass
class Finding:
    start: int
    end: int
    type: str
    src: str
    text: str
    entity: Optional[Entity] = None


def redact(text: str, session: Session, mode: str, disabled: set, deny, allow, ner) -> tuple[str, list[Finding]]:
    spans = resolve([s for s in detect(text, deny, allow, ner) if s.type not in disabled])
    out, pos, found = [], 0, []
    for s in spans:
        value = text[s.start:s.end]
        e = session.entity_for(s.type, value, text)
        out.append(text[pos:s.start])
        out.append(e.variants[script_of(value)]["fake"] if mode == "fake" else e.placeholder)
        pos = s.end
        found.append(Finding(s.start, s.end, s.type, s.src, value, e))
    out.append(text[pos:])
    return "".join(out), found


def restore(ai: str, session: Session) -> tuple[str, int]:
    hits = []
    for e in session.entities:
        tag = TAG.get(e.type, e.type)
        pats = [(C(r"(?:\[\s*)?" + tag + r"(?:\\?_|\s)" + str(e.n) + r"(?!\d)(?:\s*\])?", "i"), False, None)]
        for v in e.variants.values():
            fake = v["fake"]
            if fake and fake != e.placeholder:
                sfx = f"({SUFFIX_RE})?" if is_cyr(fake) and fake[-1].isalpha() else r"(['’]s)?"
                pre = NB if fake[0].isalnum() else ""
                post = NA if fake[-1].isalnum() else ""
                pats.append((C(pre + re.escape(fake) + sfx + post), True, v["original"]))
            for f, o in v["tokMap"]:
                sfx = f"({SUFFIX_RE})?" if is_cyr(f) else r"(['’]s)?"
                pats.append((C(NB + re.escape(f) + sfx + NA), True, o))
        for rx, has_sfx, rep in pats:
            for m in rx.finditer(ai):
                base = rep if rep is not None else e.pick_variant(ai, m.start(), m.end())["original"]
                hits.append(Span(m.start(), m.end(), base + (m.group(1) or "" if has_sfx else ""),
                                 m.end() - m.start(), "restore"))
    kept = resolve(hits)
    out, pos = [], 0
    for h in kept:
        out.append(ai[pos:h.start])
        out.append(h.type)  # the replacement text travels in .type
        pos = h.end
    out.append(ai[pos:])
    return "".join(out), len(kept)


# ============================================================================================
# CLI
# ============================================================================================

def read_text(path: str) -> tuple[str, str]:
    data = sys.stdin.buffer.read() if path == "-" else Path(path).read_bytes()
    if b"\x00" in data[:8192]:
        raise ValueError("looks like a binary file (.docx/.pdf/images are not supported; save as plain text first)")
    for enc in ("utf-8-sig", "cp1251"):
        try:
            return data.decode(enc), enc
        except UnicodeDecodeError:
            continue
    raise ValueError("cannot decode as UTF-8 or Windows-1251")


def write_text(path: str, text: str):
    if path == "-":
        sys.stdout.buffer.write(text.encode("utf-8"))
        sys.stdout.flush()
    else:
        Path(path).write_text(text, encoding="utf-8", newline="")


def derived(path: str, tag: str) -> str:
    p = Path(path)
    return str(p.with_name(f"{p.stem}.{tag}{p.suffix}"))


def eprint(*a):
    print(*a, file=sys.stderr)


def load_ner(args):
    if args.no_ner:
        return None
    try:
        sys.path.insert(0, str(HERE))
        from safeprompt_server import DEFAULT_MODELS, NerEngine  # noqa: WPS433
    except ImportError:
        return None
    eng = NerEngine(DEFAULT_MODELS, background=False)
    if eng.status != "ready":
        if not args.quiet:
            eprint(f"note: AI name model not used ({eng.reason}); built-in name rules only.")
        return None
    return eng


def lists_from_args(args):
    deny = []
    for f in args.deny_file or []:
        deny += parse_list(Path(f).read_text(encoding="utf-8"))
    deny += parse_list("\n".join(args.term or []))
    allow_src = "".join(Path(f).read_text(encoding="utf-8") + "\n" for f in args.allow_file) if args.allow_file else DEFAULT_ALLOW
    allow = parse_list(allow_src) + parse_list("\n".join(args.allow or []))
    return deny, allow


def disabled_from_args(args) -> set:
    def split(v):
        return {t.strip().upper() for x in (v or []) for t in x.split(",") if t.strip()}
    enable, disable = split(args.enable), split(args.disable)
    for t in enable | disable:
        if t not in TYPES:
            raise SystemExit(f"unknown category {t!r}; choose from: {', '.join(TYPES)}")
    return ({t for t, (_, on) in TYPES.items() if not on} - enable) | disable


def summarize(found: list[Finding]) -> str:
    counts: dict[str, int] = {}
    for f in found:
        counts[f.type] = counts.get(f.type, 0) + 1
    return ", ".join(f"{TYPES[t][0]} {n}" for t, n in sorted(counts.items(), key=lambda kv: -kv[1]))


def line_col(text: str, pos: int) -> tuple[int, int]:
    line = text.count("\n", 0, pos) + 1
    return line, pos - (text.rfind("\n", 0, pos) + 1) + 1


SRC_LABEL = {"rule": "pattern", "names": "name rules", "propagated": "earlier mention", "list": "your list", "ai": "AI model"}


def cmd_redact(args) -> int:
    deny, allow = lists_from_args(args)
    disabled = disabled_from_args(args)
    if args.output and len(args.inputs) > 1:
        raise SystemExit("-o/--output works with a single input; with several files outputs go next to each input")
    map_path = Path(args.map)
    session = Session() if args.no_map else Session.load(map_path)
    ner = load_ner(args)
    total = 0
    for inp in args.inputs:
        try:
            text, enc = read_text(inp)
        except (OSError, ValueError) as exc:
            eprint(f"error: {inp}: {exc}")
            return 2
        out_path = args.output or ("-" if inp == "-" else derived(inp, "redacted"))
        if out_path != "-" and inp != "-" and Path(out_path).resolve() == Path(inp).resolve():
            raise SystemExit(f"refusing to overwrite the input file {inp}")
        redacted, found = redact(text, session, args.mode, disabled, deny, allow, ner)
        write_text(out_path, redacted)
        total += len(found)
        if not args.quiet:
            where = "stdout" if out_path == "-" else out_path
            eprint(f"{inp if inp != '-' else 'stdin'} -> {where}: {len(found)} redacted"
                   + (f" ({summarize(found)})" if found else "") + (" [read as Windows-1251]" if enc == "cp1251" else ""))
        if args.show:
            for f in found:
                ln, col = line_col(text, f.start)
                eprint(f"  {ln}:{col}\t{f.entity.placeholder}\t{TYPES[f.type][0]}\t{SRC_LABEL[f.src]}\t{f.text}")
    if not args.no_map:
        session.save(map_path)
        if not args.quiet:
            eprint(f"mapping saved to {map_path} — it contains your real data; keep it private, delete when done.")
    return 0


def cmd_restore(args) -> int:
    map_path = Path(args.map)
    if not map_path.exists():
        raise SystemExit(f"map file {map_path} not found (use --map to point at the one written by 'redact')")
    session = Session.load(map_path)
    if args.output and len(args.inputs) > 1:
        raise SystemExit("-o/--output works with a single input")
    for inp in args.inputs:
        try:
            text, _ = read_text(inp)
        except (OSError, ValueError) as exc:
            eprint(f"error: {inp}: {exc}")
            return 2
        out_path = args.output or ("-" if inp == "-" else derived(inp, "restored"))
        restored, n = restore(text, session)
        write_text(out_path, restored)
        if not args.quiet:
            eprint(f"{inp if inp != '-' else 'stdin'} -> {'stdout' if out_path == '-' else out_path}: {n} value(s) restored")
    return 0


def cmd_scan(args) -> int:
    deny, allow = lists_from_args(args)
    disabled = disabled_from_args(args)
    ner = load_ner(args)
    report, any_found = [], False
    for inp in args.inputs:
        try:
            text, _ = read_text(inp)
        except (OSError, ValueError) as exc:
            eprint(f"error: {inp}: {exc}")
            return 2
        spans = resolve([s for s in detect(text, deny, allow, ner) if s.type not in disabled])
        any_found = any_found or bool(spans)
        if args.json:
            report.append({"file": inp, "findings": [
                {"start": s.start, "end": s.end, "line": line_col(text, s.start)[0], "type": s.type,
                 "source": s.src, "text": text[s.start:s.end]} for s in spans]})
        elif not args.quiet:
            print(f"{inp}: {len(spans)} finding(s)")
            for s in spans:
                ln, col = line_col(text, s.start)
                print(f"  {ln}:{col}\t{TYPES[s.type][0]}\t{SRC_LABEL[s.src]}\t{text[s.start:s.end]}")
    if args.json:
        sys.stdout.buffer.write(json.dumps(report, ensure_ascii=False, indent=1).encode("utf-8"))
    return 1 if any_found else 0


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(prog="safeprompt", description="Offline prompt sanitizer: redact files, restore AI answers.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def detection_opts(p):
        p.add_argument("--no-ner", action="store_true", help="don't use the local AI name model even if installed")
        p.add_argument("--term", action="append", metavar="TERM", help="always redact TERM (repeatable; 'ORG: Acme' sets the type)")
        p.add_argument("--deny-file", action="append", metavar="FILE", help="file with always-redact terms, one per line")
        p.add_argument("--allow", action="append", metavar="TERM", help="never redact TERM (repeatable)")
        p.add_argument("--allow-file", action="append", metavar="FILE", help="file with never-redact terms (replaces the default list)")
        p.add_argument("--enable", action="append", metavar="TYPES", help="turn on categories, e.g. LOCATION")
        p.add_argument("--disable", action="append", metavar="TYPES", help="turn off categories, e.g. IP,ADDRESS")
        p.add_argument("-q", "--quiet", action="store_true", help="no progress messages")

    p = sub.add_parser("redact", help="write a redacted copy of each file (+ a map for restoring)")
    p.add_argument("inputs", nargs="+", help="text files, or - for stdin")
    p.add_argument("-o", "--output", help="output file (single input only; - for stdout). Default: NAME.redacted.EXT")
    p.add_argument("--mode", choices=["placeholder", "fake"], default="placeholder", help="[PERSON_1] tags (default) or realistic fake values")
    p.add_argument("--map", default="safeprompt-map.json", help="mapping file to create/extend (default: %(default)s)")
    p.add_argument("--no-map", action="store_true", help="one-way redaction: don't write a mapping file")
    p.add_argument("--show", action="store_true", help="list every redaction with its original value (stderr)")
    detection_opts(p)
    p.set_defaults(func=cmd_redact)

    p = sub.add_parser("restore", help="put your real values back into an AI answer")
    p.add_argument("inputs", nargs="+", help="text files, or - for stdin")
    p.add_argument("-o", "--output", help="output file (single input only; - for stdout). Default: NAME.restored.EXT")
    p.add_argument("--map", default="safeprompt-map.json", help="mapping file written by 'redact' (default: %(default)s)")
    p.add_argument("-q", "--quiet", action="store_true")
    p.set_defaults(func=cmd_restore)

    p = sub.add_parser("scan", help="list what would be redacted; exit code 1 if anything is found")
    p.add_argument("inputs", nargs="+", help="text files, or - for stdin")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    detection_opts(p)
    p.set_defaults(func=cmd_scan)

    args = ap.parse_args(argv)
    if args.cmd == "redact" and args.output is None and args.inputs == ["-"]:
        args.output = "-"
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
