"""文本归一化：等长层（全半角/大小写/常用繁体）与紧凑层（剔除插字与 emoji）。"""

from __future__ import annotations

_FULLWIDTH_OFFSET = 0xFEE0

# 常用繁体字 -> 简体字，一对一映射，保证归一化前后等长、下标可还原。
_T2S = {
    "國": "国", "級": "级", "際": "际", "極": "极", "頂": "顶", "萬": "万",
    "絕": "绝", "對": "对", "選": "选", "領": "领", "網": "网", "銷": "销",
    "遠": "远", "終": "终", "壞": "坏", "穩": "稳", "賺": "赚", "漲": "涨",
    "賠": "赔", "風": "风", "險": "险", "無": "无", "過": "过", "純": "纯",
    "錯": "错", "僅": "仅", "後": "后", "倉": "仓", "價": "价", "脹": "胀",
    "資": "资", "買": "买", "撿": "捡", "寶": "宝", "傳": "传", "療": "疗",
    "醫": "医", "補": "补", "腎": "肾", "壯": "壮", "陽": "阳", "減": "减",
    "豐": "丰", "鎮": "镇", "藥": "药", "開": "开", "財": "财", "轉": "转",
    "運": "运", "養": "养", "體": "体", "維": "维", "碼": "码", "鏈": "链",
    "發": "发", "評": "评", "現": "现", "頭": "头", "賬": "账", "貨": "货",
    "礦": "矿", "滿": "满", "綠": "绿", "龍": "龙", "種": "种", "帶": "带",
    "們": "们", "虧": "亏", "衝": "冲", "錢": "钱", "質": "质", "優": "优",
    "產": "产", "業": "业", "廣": "广", "內": "内", "權": "权", "認": "认",
    "個": "个", "這": "这", "說": "说", "語": "语", "線": "线", "實": "实",
    "驗": "验", "證": "证", "書": "书", "檢": "检", "測": "测", "復": "复",
    "號": "号", "單": "单", "據": "据", "稅": "税", "費": "费", "違": "违",
    "規": "规", "則": "则", "處": "处", "罰": "罚", "條": "条", "購": "购",
    "顧": "顾", "點": "点", "護": "护", "紅": "红", "飾": "饰", "鐲": "镯",
    "墜": "坠", "觀": "观", "彌": "弥", "鑒": "鉴", "農": "农", "營": "营",
}


def _map_char(ch: str) -> str:
    code = ord(ch)
    if code == 0x3000:
        return " "
    if 0xFF01 <= code <= 0xFF5E:
        ch = chr(code - _FULLWIDTH_OFFSET)
    if "A" <= ch <= "Z":
        ch = chr(ord(ch) + 32)
    return _T2S.get(ch, ch)


def normalize_text(text: str) -> str:
    """等长归一化：全角转半角、英文小写、常用繁体转简体。"""
    if not text:
        return ""
    return "".join(_map_char(ch) for ch in text)


_ORDINAL_SUFFIX_1CHAR = frozenset(
    "步款次集章期轮节课道回遍趟代批件页卷册部组场棒手季周月天年篇局盘单类线关条"
)
_ORDINAL_SUFFIX_2CHAR = (
    "部分", "阶段", "季度", "人称", "产业", "世界", "语言",
    "反应", "印象", "现场", "时间", "学历",
)


def is_ordinal_first(norm_text: str, after: int) -> bool:
    """「第一」结束于 after 时，判断后文是否为序数语境（第一步/第一款）。"""
    if after < len(norm_text) and norm_text[after] in _ORDINAL_SUFFIX_1CHAR:
        return True
    if after + 2 <= len(norm_text) and norm_text[after:after + 2] in _ORDINAL_SUFFIX_2CHAR:
        return True
    return False


_DROP_COMPACT_CHARS = frozenset(" .·・•.-_~*#^/|\\")


def _is_drop_compact(ch: str) -> bool:
    if ch in _DROP_COMPACT_CHARS or ch.isspace():
        return True
    code = ord(ch)
    if code in (0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF):
        return True
    if 0xFE00 <= code <= 0xFE0F:
        return True
    if 0x20D0 <= code <= 0x20FF:
        return True
    if 0x2190 <= code <= 0x21FF:
        return True
    if 0x2300 <= code <= 0x23FF:
        return True
    if 0x2600 <= code <= 0x27BF:
        return True
    if 0x2B00 <= code <= 0x2BFF:
        return True
    if 0x1F000 <= code <= 0x1FAFF:
        return True
    if 0x1F1E6 <= code <= 0x1F1FF:
        return True
    return False


def normalize_compact(text: str) -> tuple[str, list[int]]:
    """剔除空白、零宽字符、emoji 与装饰分隔符，返回紧凑串及原文下标映射。"""
    norm = normalize_text(text or "")
    chars: list[str] = []
    indexes: list[int] = []
    for index, ch in enumerate(norm):
        if _is_drop_compact(ch):
            continue
        chars.append(ch)
        indexes.append(index)
    return "".join(chars), indexes
