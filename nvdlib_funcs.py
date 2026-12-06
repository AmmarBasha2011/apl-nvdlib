"""مولّد تلقائياً — مكتبة nvdlib لـ APL.

مكتبة nvdlib للغة APL.

كل الأسماء وُلّدت آلياً من معرّفات الحزمة الحقيقية nvdlib، وتُرجم كل اسم إلى مسار
Python كامل. كل عنصر يشير إلى كائن Python حقيقي في الحزمة.
"""

import re

NVDLIB_FUNCS = {
    "نفدليب_ساورك_سيرتش_ساورك": "nvdlib.source.searchSource",
    "نفدليب_ساورك_سيرتش_ساورك_V2": "nvdlib.source.searchSource_V2",
    "نفدليب_كب_سيرتش_CPE": "nvdlib.cpe.searchCPE",
    "نفدليب_كب_سيرتش_CPE_V2": "nvdlib.cpe.searchCPE_V2",
    "نفدليب_كب_سيرتش_CP_يماتش": "nvdlib.cpe.searchCPEmatch",
    "نفدليب_كب_سيرتش_CP_يماتش_V2": "nvdlib.cpe.searchCPEmatch_V2",
    "نفدليب_كف_سيرتش_CVE": "nvdlib.cve.searchCVE",
    "نفدليب_كف_سيرتش_CVE_V2": "nvdlib.cve.searchCVE_V2",
    "نفدليب_كلاسيس_CPE": "nvdlib.classes.CPE",
    "نفدليب_كلاسيس_CVE": "nvdlib.classes.CVE",
    "نفدليب_كلاسيس_CVE_جيتفارس": "nvdlib.classes.CVE.getvars",
    "نفدليب_كلاسيس_CVE_هيستوري": "nvdlib.classes.CVEHistory",
    "نفدليب_كلاسيس_ساورك": "nvdlib.classes.Source",
    "نفدليب_كلاسيس_طابق_نص": "nvdlib.classes.MatchString",
    "نفدليب_هيستوري_سيرتش_CVE_هيستوري": "nvdlib.history.searchCVEHistory",
    "نفدليب_هيستوري_سيرتش_CVE_هيستوري_V2": "nvdlib.history.searchCVEHistory_V2",
}

NVDLIB_CONSTS = {
}

IMPORT_MODULES = ['nvdlib', 'nvdlib.classes', 'nvdlib.cpe', 'nvdlib.cve', 'nvdlib.history', 'nvdlib.source']
IMPORT_CHECK = r"(?<![\w.])(?:nvdlib)\."
IMPORT_STATEMENT = "import " + ", ".join(IMPORT_MODULES)

NVDLIB_HELP = [
    "# nvdlib - مكتبة nvdlib للغة APL",
]

_NVDLIB_TOKEN = re.compile(
    r"(?P<dot>\.)?"
    r"(?P<word>(?!\d)[\w\u064B-\u065F\u0670]+)"
    r"(?P<open>\s*\()?"
)

USER_NAMES = set()


def _nvdlib_replace(match):
    dot = match.group("dot")
    word = match.group("word")
    open_paren = match.group("open")
    if word in USER_NAMES:
        return match.group(0)
    if dot:
        return match.group(0)
    if word in NVDLIB_CONSTS:
        return NVDLIB_CONSTS[word]
    if word in NVDLIB_FUNCS:
        return NVDLIB_FUNCS[word] + (open_paren or "")
    return match.group(0)


def NVDLIB_SUBSTITUTE(text):
    """يترجم كلمات المكتبة في نص واحد ويُرجع المترجم."""
    if not text:
        return text
    return _NVDLIB_TOKEN.sub(_nvdlib_replace, text)
