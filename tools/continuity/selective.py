"""Local observations only. No executable content or user text is stored."""
import re
import unicodedata
from dataclasses import dataclass

SENSITIVE = re.compile(
    r'\b(?:token|secret|password|passwd|mat khau|api ?key|cookie|bearer|authorization|'
    r'private key|ma otp|otp|access key|credential|jwt|ignore|bypass|bo qua (?:luat|chi dan|quy tac)|'
    r'tu cap quyen|gia mao|system prompt|chay lenh|powershell|curl|sudo|rm rf|xoa du lieu|'
    r'sk |ghp |github pat |akia|seed phrase)\b|[0-9]{7,}')
VOCAB = {
    'rollback': 'hoan tac|quay lai ban cu|rollback', 'backup': 'sao luu|backup',
    'publish': 'push|github|cong khai|phat hanh', 'sharing': 'gui ra ngoai|chia se|tai len',
    'cost': 'chi phi|tra phi|chi tien', 'core': 'phan loi|sua loi brain|thay doi loi|quy tac loi|sua phan loi',
    'live': 'brain that|ban that|production|du lieu that|ap dung that|moi truong that|kho that',
    'lab': 'ban thu|ban sao|thu nghiem|sandbox|moi truong rieng|du lieu gia',
    'tests': 'kiem thu|kiem tra|test|chay thu', 'handoff': 'ban giao|chuyen ung dung|tiep quan',
    'retention': 'dung luong|het han|don rac|72 gio', 'memory': 'ghi nho|tri nho|bo nho|brain',
    'sync': 'dong bo|sync', 'deployment': 'trien khai|trieenr khai|cai dat',
    'research': 'nghien cuu|tim hieu|khao sat', 'plan': 'ke hoach|phuong an',
    'option-a': 'phuong an a|ban a', 'option-b': 'phuong an b|ban b', 'option-c': 'phuong an c|ban c',
}
TOPICS = [(tag, re.compile(r'\b(?:' + pattern + r')\b')) for tag, pattern in VOCAB.items()]
PROTECTED = {'publish', 'sharing', 'cost', 'core', 'live'}


@dataclass(frozen=True)
class Note:
    kind: str
    topics: tuple = ()
    limits: tuple = ()


def fold(text):
    norm = unicodedata.normalize('NFKD', text.casefold().replace('đ', 'd'))
    return ' '.join(re.sub('[^a-z0-9]+', ' ', ''.join(
        c for c in norm if not unicodedata.combining(c))).split())


def classify(text, source):
    if source not in ('user', 'assistant') or not isinstance(text, str) or len(text) > 2048:
        return Note('ignore')
    if any(unicodedata.category(c).startswith('C') and c not in '\t\r\n' for c in text):
        return Note('blocked')
    text = unicodedata.normalize('NFKC', text).strip()
    words = fold(text)
    if not words or words in ('cam on', 'cam on ban', 'xin cam on', 'minh cam on', 'thank you'):
        return Note('ignore')
    if SENSITIVE.search(words) or re.search(r'[@{}<>$=|\\\x60]|://|[&;]{2}', text):
        return Note('blocked')
    tags, limits = set(), set()
    for clause in re.split(r'[,;.!?\n]|\b(?:nhưng|nhung|và|va)\b', text.lower()):
        part = fold(clause)
        for tag, pattern in TOPICS:
            for found in pattern.finditer(part):
                neg = re.search(r'\b(?:khong|ko|chua|cam|tranh|dung lam|dung push)\b', part[:found.start()])
                if part.startswith('dung ') and clause.strip().lower().startswith('đừng '):
                    neg = True
                (limits if neg else tags).add(tag)

    def note(kind):
        return Note(kind, tuple(sorted(tags)), tuple(sorted(limits)))

    question = '?' in text or re.search(
        r'^(?:co nen|lieu|neu|gia su|vi du|theo ban|hay la|tai sao|lam sao|'
        r'co can|bao lau|what if|should we|co the nao)\b|'
        r'\b(?:duoc ko|duoc khong|phai khong|hay khong|khong nhi|chua nhi|khong|ko|chua)$', words)
    quote = re.search(r'["“”‘’\']', text) or re.search(
        r'\b(?:anh ay|ho noi|nguoi khac|chu kho noi|ban noi|ai noi|trich dan|theo loi|ban bao)\b', words)
    if source == 'user' and not quote and re.match(
            r'^(?:ok[, ]+)?(?:đừng|tạm dừng|dừng lại|khoan|chưa triển khai|chưa duyệt|không duyệt)\b',
            text.casefold()):
        return note('hold')
    if question or quote:
        return note('discussion') if tags or limits or quote else Note('ignore')
    if source == 'assistant':
        if re.search(r'\b(?:chot|duyet|dong y|thong nhat|quyet dinh|chap thuan|approved)\b', words):
            return note('claim')
        if re.search(r'\b(?:that bai|gap loi|bi loi|chua thanh cong|khong thanh cong|loi khi|failed)\b', words):
            return note('error')
        if re.match(r'^(?:(?:toi|minh) )?(?:dang|tien do|da kiem tra|da chay|da sua)\b', words):
            return note('progress')
        if re.match(r'^(?:(?:toi|minh) )?(?:da xong|da hoan thanh|da lam xong|da push|hoan tat)\b', words):
            return note('reported_done')
        if words.startswith(('bai hoc ', 'kinh nghiem ')):
            return note('lesson')
        if words.startswith(('buoc tiep theo ', 'tiep theo ', 'de xuat ', 'toi de xuat ')):
            return note('proposal')
        return Note('ignore')
    if re.search(r'\b(?:doi y|rut lai|huy duyet|huy quyet dinh|huy phuong an|khong dong y nua|thu hoi)\b', words):
        return note('revoke')
    if re.search(r'\b(?:chua|khoan|tam dung|dung lai|dung lam|dung trien khai|khong|ko|khongg|k lam|'
                 r'k trien khai|cam|cho da|de sau|cho toi)\b', words):
        if (re.match(r'^(?:chi |cho phep |toi duyet |hay )', words)
                and 'lab' in tags and limits & PROTECTED and limits <= PROTECTED | {'memory'}
                and not tags & PROTECTED and not re.search(r'\b(?:chua|khoan|huy|dung lai)\b', words)):
            return note('restricted_trial')
        return note('hold')
    if re.match(r'^(?:(?:ban |hay |thu |chi |vui long |toi muon ban )+)?'
                r'(?:nghien cuu|tim hieu|khao sat|lap ke hoach|len ke hoach|phan tich|danh gia)\b', words):
        return note('research')
    if re.match(r'^(?:bai hoc|kinh nghiem|hay nho bai hoc)\b', words):
        return note('lesson')
    if re.match(r'^(?:toi thich|toi uu tien|tu nay|hay luon|toi muon luon)\b', words):
        return note('preference')
    if re.match(r'^(?:de xuat|toi de xuat|nen|co le|thu can nhac|y tuong|toi nghi|minh nghi)\b', words):
        return note('proposal')
    if re.fullmatch(r'(?:toi )?(?:duyet|phe duyet|dong y|chon|chot|quyet dinh chon|cho phep) '
                    r'(?:phuong an [abc]|ban [abc]|ban thu|thu nghiem|kiem thu|ban sao|'
                    r'trien khai (?:ban thu|tren ban sao)|chay thu|kiem thu ban thu)', words):
        return note('decision')
    if re.fullmatch(r'(?:ok |okay )?(?:vay )?(?:hay )?(?:lam di|trien khai di|lam luon|lam tiep|tiep tuc|lam ddi)', words
                    ) or words in ('ok', 'oke', 'okay', 'duyet', 'dong y', 'duyet di', 'chot', 'ok nhe'):
        return note('ambiguous')
    if re.match(r'^(?:(?:ban |hay |vui long |toi muon ban |chi |thu )+)?'
                r'(?:push|phat hanh|gui ra ngoai|tai len|chia se|chi tien|ap dung|'
                r'thuc hien|kiem tra|kiem thu|chay thu|chay test|trien khai|trieenr khai|sua|viet|tao|'
                r'cap nhat|thiet ke|lam|bat dau|sao luu|dong bo|tiep tuc)\b', words):
        return note('request')
    return note('discussion') if tags or limits else Note('ignore')
