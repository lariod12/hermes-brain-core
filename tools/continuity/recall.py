#!/usr/bin/env python3
"""Retrieve relevant lessons, jobs, skills and reference sections before planning.

Read local Markdown sources and report evidence by path and line.
Results are suggestions only."""
import argparse
import importlib.util
import json
import os
import re
import stat
import sys
import time
import unicodedata
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_ROOT = HERE.parents[1]
LESSONS = 'brain/lessons'
JOBS = 'brain/jobs'
SKILL_GLOB = 'skills/**/SKILL.md'
CONTEXT_DIRS = (('brain/continuity', 'continuity'), ('brain/decisions', 'decision'),
                ('brain/projects', 'project'))
CONTEXT_FILES = (('brain/rules.md', 'rules'),)
BLOCKED_DIRS = ('draft-auto',)
TOPICS_NAME = 'context_topics.json'

WEIGHTS = dict(trigger=10.0, tag=6.0, symptom=5.0, title=4.0, heading=6.0, body=1.5)
PROOF_WEIGHT = 0.5
BODY_CAP = 6.0
CONFIDENCE = dict(high=1.3, med=1.0, low=0.7)
STALE_FACTOR = 0.3
MIN_SCORE = 2.0
PROOF_MIN_BASE = 4.0       # Ignore proof below this threshold.
DEFAULT_MIN_RATIO = 0.25   # Filter noise relative to the top result.
PRECISE_LEAD = 1.5         # Require a 1.5x lead for an explicit entity to suppress secondary results.
MIN_TOKEN = 3
ORPHAN_FACTOR = 0.35       # Avoid matching unrelated compounds on a shared syllable.
PHRASE_BONUS = 1.0         # Each additional token in a metadata phrase.
GENERIC_ACTIONS = frozenset({('danh', 'gia'), ('kiem', 'tra')})  # Generic operations do not identify a subject.
PAUSE_PHRASE = ('tam', 'dung')  # Split pause tokens can match unrelated film lessons.
SKILL_NAME_WEIGHT = 8.0    # Declared skill names act as triggers.
CONTEXT_FACTOR = 0.9       # Prioritize operational documents over reference sections.
COMMON_SHARE = 0.35        # Terms in over 35% of an area are common.
COMMON_FLOOR = 0.5
SNIPPET_MAX = 160
WHY_MAX = 150
SECTION_CHARS = 400
PHRASE_MIN_WORDS = 2       # Shortest literal phrase for --discover.
PHRASE_MAX_WORDS = 4       # Limit length to avoid matching whole sentences.

SKIP_TYPES = ('lessons', 'index', 'aggregate', 'moc', 'job-category')
INACTIVE_STATUS = ('draft', 'superseded', 'archived', 'obsolete', 'expired', 'rejected', 'inactive')
STOPWORDS = frozenset('''khong nhung duoc cua cho voi nay do khi nhu thi ma mot cac roi nen de vao
cung rat hon nao vay cac viec lam giup the and for with this that from not are was his her its
hay phai gi sao the nao minh ban toi chung ta ho se da dang bi co the'''.split())
LIST_KEYS = ('tags', 'triggers', 'applies_to')

# Match intent using concept groups.
# Intersect required groups and accept any alternative.
# Match adjacent accent-folded phrases. Suppress phrases
# after negation unless prevention itself is the intent.
NEGATORS = frozenset('khong chang ko k0'.split())
INTENT_WEIGHT = 1.5
BRIDGE_MAX_DF = 6
DUP_JACCARD = 0.80
DUP_CONTAINMENT = 0.92
BOILERPLATE_TOKENS = frozenset('''tai lieu ghi chu noi dung cap nhat trang thai ban ghi
duong dan tieu de mo ta thong tin huong dan bai viet phan muc chuong muc xem them lien ket'''.split())

INTENTS = (
    {
        'id': 'brain-health-growth',
        'label': 'brain health, gaps and upgrades',
        'route': ['brain/continuity/growth.md'],
        # A bare knowledge term overmatches unrelated topics.
        # Route questions about AI memory weaknesses to health
        # without implying a database choice.
        'require': [['bo nao', 'nao bo', 'hermes-brain', 'kho tri thuc', 'he thong tri thuc',
                     'tri nho ai']],
        'any': [
            ['suc khoe', 'khoe manh', 'khoe', 'on khong', 'lanh manh', 'on ap'],
            ['thieu sot', 'thieu', 'lo hong', 'khoang trong', 'gap', 'yeu kem', 'chua day du',
             'thieu du lieu', 'thieu gi', 'thieu cai gi', 'con thieu', 'bo sung', 'sung them',
             'diem yeu', 'diem mu', 'nhuoc diem'],
            ['nang cap', 'cai thien', 'nang', 'phat trien', 'tien bo', 'truong thanh', 'mo rong'],
        ],
        'anchors': [['thieu', 'tai pham', 'truong thanh', 'tien bo', 'cai thien', 'nang cap',
                     'nang', 'khoe', 'suc khoe', 'lo hong', 'yeu kem']],
        'canonical': ['tu hoc', 'chong tai pham', 'tien bo'],
    },
    {
        'id': 'memory-storage',
        'label': 'memory storage, database selection and vector search',
        'route': ['brain/decisions/storage.md'],
        'require': [],
        # Require personal memory context or an explicit
        # technology choice with a storage object. Exclude
        # graphics, math, sales databases and image saving.
        'gate': [
            [['tri nho', 'bo nho', 'memory', 'bai hoc', 'kinh nghiem', 'hermes', 'bo nao',
              'dai han', 'he thong ca nhan', 'tro ly', 'assistant', 'agent']],
            [['doi', 'thay', 'chuyen', 'nang cap', 'chon', 'chon dung', 'nen dung'],
             ['database', 'db', 'sqlite', 'postgres', 'postgresql', 'csdl', 'vector',
              'luu tru', 'luu du lieu', 'embedding']],
        ],
        # Exclude physical devices and RAM.
        'deny': [
            ['the nho', 'the sd', 'the nho sd', 'sd card', 'memory card', 'thanh ram',
             'ram may', 'o cung', 'usb', 'the tuong nho'],
        ],
        # Each alternative needs a storage or technology signal.
        # Memory weaknesses alone indicate a health question.
        # Questions about both weaknesses and storage can
        # still match both through storage terms such as
        # long-term memory, databases and vectors.
        'any': [
            ['luu du lieu', 'luu tri nho', 'luu tri thuc', 'luu tru', 'luu lai', 'cach luu',
             'luu o dau', 'bo nho dai han', 'memory', 'file based', 'file-based'],
            ['database', 'db', 'sqlite', 'postgres', 'postgresql', 'csdl', 'co so du lieu',
             'doi database', 'thay database', 'chuyen database', 'doi db'],
            ['vector', 'vec to', 'embedding', 'semantic search', 'tim vector',
             'tim kiem vector', 'vector db', 'vector store', 'chi muc vector',
             'co so du lieu vector', 'tim kiem ngu nghia'],
        ],
        'anchors': [['luu', 'database', 'file', 'markdown', 'sqlite', 'postgres', 'postgresql',
                     'index', 'tra cuu', 'vector', 'bo nho', 'embedding']],
        'canonical': ['file', 'markdown', 'database', 'index', 'tra cuu'],
    },
    {
        'id': 'project-overview',
        'label': 'project overview and activity map',
        'route': ['brain/projects/overview.md'],
        'require': [['bo nao', 'nao bo', 'hermes-brain', 'kho tri thuc', 'he thong tri thuc']],
        'any': [
            ['toan canh', 'ban do', 'tong quan', 'hoat dong', 'tien do', 'cau truc', 'kien truc',
             'so do', 'dang co', 'da lam gi', 'lam gi', 'muc tieu', 'tinh hinh',
             'tinh hinh chung', 'tinh hinh hien tai', 'toan canh chung', 'hoat dong chung',
             'dang the nao', 'ra sao'],
        ],
        'anchors': [['muc tieu', 'dang co', 'tong quan', 'toan canh', 'ban do', 'hoat dong',
                     'tien do', 'cau truc', 'kien truc', 'so do']],
        'canonical': ['bo nao', 'du an', 'muc tieu'],
    },
    {
        'id': 'self-learning',
        'label': 'prevent recurring mistakes and learn from them',
        'route': ['brain/continuity/growth.md'],
        'require': [['bo nao', 'he thong', 'quy trinh', 'loi', 'tai pham', 'kinh nghiem',
                     'bai hoc', 'tri thuc']],
        'any': [
            ['tu hoc', 'hoc hoi', 'hoc tu loi', 'hoc tu sai', 'rut kinh nghiem',
             'chong tai pham', 'tranh tai pham', 'tranh loi tai pham', 'tai pham',
             'loi lap lai', 'lap lai loi', 'khong lap lai loi', 'bai hoc sau'],
        ],
        'anchors': [['tu hoc', 'tai pham', 'kinh nghiem', 'bai hoc', 'loi', 'nang', 'tien bo',
                     'truong thanh', 'thieu']],
        'canonical': ['tu hoc', 'tai pham', 'kinh nghiem', 'bai hoc'],
        'negation': False,
    },
    # Route to the handoff index only for clear intent.
    {
        'id': 'continuity-role-permission',
        'label': 'roles and permissions when handing off to another agent',
        'route': ['brain/continuity/index.md'],
        'require': [
            ['toi la ai', 'ai moi', 'nhan vien moi', 'nguoi moi', 'coordinator ke nhiem',
             'ke nhiem', 'ban giao', 'tiep quan', 'nhan ban', 'nhan viec', 'vao kho',
             'vao lam', 'khoi dong lai', 'chua ro vai tro', 'chua ro quyen',
             'chua biet vai tro', 'chua ro minh la ai', 'minh la ai'],
            ['vai tro', 'quyen', 'quyen han', 'phan quyen', 'chi doc', 'duoc doc',
             'duoc ghi', 'doc va ghi', 'doc ghi', 'doc hay ghi', 'de xuat', 'coordinator',
             'nhan vien', 'duoc lam gi', 'lam duoc gi', 'duoc phep lam gi',
             'chua ro vai tro', 'chua ro quyen', 'chua ro minh la ai'],
        ],
        'deny': [
            ['phim', 'kich ban', 'nhan vat', 'dien vien', 'canh quay', 'video', 'clip'],
        ],
        # Require specific anchors on the same line. General guidance
        # also mentions read-only access and staff roles.
        'anchors': [['toi la ai', 'chua ro vai tro', 'chua ro quyen', 'coordinator ke nhiem',
                     'nhan vien chi doc', 'doc ghi', 'doc va ghi', 'de xuat', 'vai tro']],
        'canonical': ['vai tro', 'quyen', 'coordinator', 'nhan vien', 'chi doc'],
        'negated_block': True,
        'strict_anchors': True,
    },
    {
        'id': 'continuity-resume-handoff',
        'label': 'switch machines or resume unfinished work without duplication',
        'route': ['brain/continuity/index.md'],
        'require': [
            ['doi may', 'may moi', 'sang may', 'chuyen may', 'may cu', 'may khac',
             'cai may', 'cai lai may', 'tiep quan', 'ban giao', 'nhan ban',
             'noi viec', 'viec do', 'dang do', 'con do', 'viec dang do',
             'cong viec do', 'viec cu', 'active', 'done', 'paused', 'khoi dong lai'],
            ['noi viec', 'noi lai', 'tiep tuc', 'lam tiep', 'lam lai', 'lam trung',
             'chay lai', 'active', 'done', 'ket qua buoc truoc', 'buoc ke tiep',
             'buoc tiep theo', 'chua xong', 'khong lam trung', 'khong lam lai',
             'khong chay lai', 'mo lai viec', 'tiep quan cong viec', 'trao doi',
             'lam not viec', 'hoan thanh not'],
        ],
        'deny': [
            ['phim', 'canh phim', 'quay phim', 'may quay', 'dien anh', 'video',
             'camera', 'kich ban', 'nhan vat', 'clip'],
        ],
        # Bare active and done labels also occur in general guidance.
        # Use phrases specific to resuming work.
        'anchors': [['noi viec', 'paused', 'khong chay lai', 'kiem ket qua buoc truoc',
                     'cho lenh tiep tuc', 'chi trao doi', 'trao doi', 'discussion',
                     'buoc ke tiep']],
        'canonical': ['noi viec', 'paused', 'done', 'khong chay lai'],
        'negated_block': True,
        'strict_anchors': True,
    },
    # Receipts and duplicate prevention across machines.
    {
        'id': 'continuity-receipt-handoff',
        'label': 'receipts, lost responses and duplicate sends across machines',
        'route': ['brain/continuity/index.md'],
        # Combine delivery signals with missing confirmations,
        # disconnects, receipts, duplicate sends and device changes.
        # Network loss alone provides no delivery signal.
        'any': [[
            'gui', 'send', 'resend', 'bien nhan', 'receipt',
            'mat phan hoi', 'mat xac nhan', 'chua xac nhan', 'mat ket noi',
            'ngat ket noi', 'rot ket noi', 'dut ket noi', 'mat mang', 'ngat mang',
            'roi mang', 'mat wifi', 'mat internet', 'gian doan ket noi',
            'ket noi gian doan', 'ket noi bi gian doan', 'ket noi bi ngat',
            'ket noi bi mat', 'mang bi ngat', 'mang bi mat',
            'connection lost', 'disconnect', 'connection reset',
            'doi may', 'may moi', 'gui trung', 'gui lap',
            'tranh gui lai', 'da nhan roi',
        ]],
        'gate': [
            # Send with uncertain delivery or lost response.
            [['gui', 'send', 'resend'],
             ['mat ket noi', 'ngat ket noi', 'rot ket noi', 'dut ket noi',
              'mat mang', 'ngat mang', 'roi mang', 'mat wifi', 'mat internet',
              'connection lost', 'disconnect', 'connection reset',
              'mat xac nhan', 'khong co xac nhan', 'khong thay xac nhan',
              'chua xac nhan', 'khong duoc xac nhan', 'khong nhan duoc xac nhan',
              'mat phan hoi', 'khong co phan hoi', 'khong thay phan hoi',
              'chua thay phan hoi', 'khong nhan duoc phan hoi',
              'mat tin hieu xac nhan', 'mat bao',
              'chua biet da toi noi', 'chua biet toi noi', 'chua biet da den noi',
              'chua biet da nhan', 'chua ro da toi noi', 'chua ro da nhan',
              'da toi noi chua', 'toi noi chua', 'den noi chua',
              'chua toi noi', 'chua den noi']],
            # Require a duplicate-send phrase rather than isolated syllables.
            [['gui', 'send', 'resend'],
             ['gui trung', 'gui lap', 'gui 2 lan', 'gui hai lan', 'gui nhieu lan',
              'send duplicate']],
            # Connection interrupted and action status uncertain,
            # even without explicit mention of sending.
            [['mat ket noi', 'ngat ket noi', 'rot ket noi', 'dut ket noi',
              'mat mang', 'ngat mang', 'roi mang', 'mat wifi', 'mat internet',
              'connection lost', 'disconnect', 'connection reset',
              'gian doan ket noi', 'ket noi gian doan', 'ket noi bi gian doan',
              'ket noi bi ngat', 'ket noi bi mat', 'mang bi ngat', 'mang bi mat'],
             ['da thuc hien', 'chua thuc hien', 'thuc hien chua',
              'da lam', 'chua lam', 'lam chua', 'da lam xong', 'chua lam xong',
              'lam xong chua', 'da xong', 'chua xong', 'xong chua',
              'da hoan thanh', 'chua hoan thanh', 'hoan thanh chua',
              'da trien khai', 'chua trien khai', 'trien khai chua']],
            # Retry after receipt while the sender still shows pending.
            [['gui lai', 'gui them', 'gui lai ban', 'resend'],
             ['bien nhan', 'da nhan', 'ben kia da nhan', 'ben nhan da nhan',
              'da nhan roi', 'chua bao thanh cong', 'chua bao da nhan',
              'chua bao nhan', 'chua bao ket qua', 'may gui chua bao']],
            # Switch devices after receipt or avoid sending again.
            [['doi may', 'may moi', 'sang may', 'chuyen may', 'may khac',
              'may cu', 'cai may', 'cai lai may', 'doi thiet bi', 'thay may'],
             ['tranh gui lai', 'khong gui lai', 'tranh gui trung', 'khong gui trung',
              'tranh gui lap', 'khong gui lap', 'ben kia da nhan', 'ben nhan da nhan',
              'nguoi nhan da nhan', 'da nhan roi', 'khong gui them', 'gui trung',
              'gui lap']],
            # Receipt with a task step or closure.
            [['bien nhan', 'receipt', 'xac nhan da nhan', 'xac nhan nhan',
              'ben kia da nhan', 'da nhan chua', 'co bien nhan', 'ack',
              'acknowledgement'],
             ['buoc', 'dong viec', 'hoan thanh', 'thuc hien', 'chung minh',
              'cong viec', 'ket qua', 'tien do', 'da lam', 'xong']],
            # Missing response or confirmation with a task step or closure.
            [['mat phan hoi', 'mat xac nhan', 'khong co xac nhan',
              'khong thay xac nhan', 'chua xac nhan', 'khong thay phan hoi',
              'chua thay phan hoi', 'mat tin hieu xac nhan', 'khong co phan hoi'],
             ['buoc', 'dong viec', 'hoan thanh', 'thuc hien', 'chung minh',
              'cong viec', 'ket qua', 'tien do', 'da lam', 'xong']],
        ],
        'deny': [
            ['phim', 'canh phim', 'quay phim', 'may quay', 'dien anh', 'video',
             'camera', 'kich ban', 'nhan vat', 'clip'],
            ['hoa don', 'invoice', 'billing', 'thanh toan', 'bien lai', 'xuat hoa don'],
            ['gui moi', 'soan moi'],
        ],
        # Require a single line linking destination verification
        # to a receipt or missing response. Never guess the first section.
        'anchors': [['doi chieu', 'hien vat', 'dich'], ['mat phan hoi', 'bien nhan']],
        'snippet_focus': [['doi chieu', 'hien vat', 'dich'],
                          ['mat phan hoi', 'bien nhan']],
        'canonical': ['doi chieu', 'hien vat', 'dich', 'bien nhan', 'mat phan hoi'],
        'suggest_terms': ['biên nhận', 'bàn giao'],
        'negated_block': True,
        'strict_anchors': True,
    },
    {
        'id': 'continuity-machine-check',
        'label': 'verify the current machine before acting on prior machine state',
        'route': ['brain/continuity/index.md'],
        'require': [
            ['may cu', 'may nay', 'may khac', 'doi may', 'may moi', 'sang may',
             'chuyen may', 'cai lai may'],
        ],
        'any': [
            ['kiem gi', 'kiem may', 'kiem tra may', 'so may', 'so voi thuc te',
             'doi chieu may', 'thuc te', 'kiem tra thuc te'],
        ],
        'deny': [
            ['phim', 'quay phim', 'may quay', 'dien anh', 'video', 'camera'],
        ],
        'anchors': [['may cu', 'may nay', 'thuc te', 'khong chay lenh nhung',
                     'khong sao chep']],
        'canonical': ['may cu', 'may nay', 'thuc te', 'kiem'],
        'negated_block': True,
        'strict_anchors': True,
    },
    {
        'id': 'continuity-paused-state',
        'label': 'can suspended work or discussion resume automatically?',
        'route': ['brain/continuity/index.md'],
        'require': [
            ['tam dung', 'paused', 'pause', 'thao luan', 'discussion', 'trao doi',
             'dang thao luan', 'moi trao doi'],
        ],
        'any': [
            ['tu chay tiep', 'tu dong chay tiep', 'tu dong tiep tuc', 'tu tiep tuc',
             'tu dong chay', 'tu chay', 'tu mo lai', 'tu khoi dong lai',
             'duoc chay tiep', 'duoc tiep tuc', 'tiep tuc chay', 'chay tiep tuc',
             'cho lenh', 'tu lam tiep', 'tu lam', 'lam tiep', 'lam tiep khong',
             'phai lam tiep', 'co lam tiep', 'co phai lam', 'duoc lam tiep',
             'duoc bat dau', 'bat dau chua', 'bat dau khong', 'co duoc bat dau',
             'bat tay', 'bat tay lam', 'bat tay vao lam', 'bat tay vao viec',
             'da bat tay', 'da duoc bat tay', 'bat dau lam', 'bat dau trien khai',
             'da bat dau', 'da lam chua', 'da lam', 'da thuc hien', 'da trien khai',
             'da duyet', 'duoc duyet', 'da phe duyet', 'duoc phe duyet', 'da chot'],
        ],
        'deny': [
            ['phim', 'dung phim', 'tam dung may', 'may quay', 'quay phim',
             'may tinh', 'dien anh', 'video', 'camera', 'canh quay', 'clip',
             'nhac', 'nhac nen', 'thiet bi', 'thiet bi am thanh', 'loa'],
        ],
        # Use an anchor specific to the status line. Standalone status
        # codes also occur in general instructions.
        'anchors': [['paused', 'cho lenh tiep tuc', 'chi trao doi', 'discussion',
                     'khong chay lai', 'kiem ket qua buoc truoc', 'buoc ke tiep']],
        'canonical': ['paused', 'cho lenh tiep tuc', 'discussion', 'done',
                      'khong chay lai'],
        'negated_block': True,
        'strict_anchors': True,
    },
    # Post-task evidence in growth.
    {
        'id': 'continuity-old-error-recheck',
        'label': 'where to check whether a previous error was fixed',
        'route': ['brain/continuity/growth.md'],
        'require': [
            ['loi cu', 'sai cu', 'loi truoc', 'loi da qua', 'khuyet diem cu',
             'van de cu', 'bai hoc cu', 'loi tai pham', 'tai pham'],
        ],
        'any': [
            ['xem dau', 'xem o dau', 'coi dau', 'coi o dau', 'cho nao', 'o dau',
             'cho xem', 'xem cho', 'lam sao biet', 'khi nao biet', 'biet that',
             'that su', 'kiem chung', 'bang chung', 'xac minh', 'doi chieu',
             'danh gia lai', 'do lai', 'truoc sau', 'truoc va sau', 'tieu chi',
             'kiem tra xem', 'xem lai', 'coi lai', 'xem co', 'cho biet',
             'biet da sua', 'biet that su', 'sua duoc chua', 'da sua chua',
             'sua chua', 'da sua roi', 'da sua that', 'sua that su',
             'sua thanh cong', 'da khac phuc', 'khac phuc xong', 'het tai pham',
             'khong tai pham', 'sua xong', 'trich dung hai moc', 'hai moc'],
        ],
        'anchors': [['tung tieu chi', 'truoc sau', 'truoc va sau', 'sua thanh cong',
                     'that bai', 'tai pham', 'hai moc', 'trich dung hai moc',
                     'khong tu nang diem', 'dong viec']],
        'canonical': ['tai pham', 'truoc sau', 'tieu chi', 'that bai', 'sua thanh cong'],
        'negated_block': True,
        'strict_anchors': True,
    },
)

RAW_RE = re.compile(r'[0-9a-z]+')
SECRET_RE = re.compile(
    r'(sk-[a-z0-9][a-z0-9-]{6,}|[a-f0-9]{32,}|(?:token|api[_-]?key|mat[_\s-]?khau|password|'
    r'secret|passphrase)\s*[:=]\s*\S+)', re.IGNORECASE)


# Normalization and tokenization

def fold(text):
    """Fold Vietnamese accents for equivalent queries."""
    text = unicodedata.normalize('NFD', str(text or '').casefold().replace('đ', 'd'))
    text = ''.join(c for c in text if not unicodedata.combining(c))
    return unicodedata.normalize('NFKC', text).lower()


# Keep intent rules separate from the alphabet used for indexing note text.
# Adjacent characters supply phrase evidence for scripts without word spaces.
UNSPACED = r'\u0e00-\u0eff\u1780-\u17ff\u3040-\u30ff\u3400-\u9fff\uf900-\ufaff\U00020000-\U000323af'
NOTE_TERMS = re.compile(rf'(?=[^\W_])[{UNSPACED}]|[^\W_{UNSPACED}]+')


def analyze(text):
    """Index Unicode text, retaining the existing Latin word and stop-word rules."""
    folded = fold(text)
    raw = (RAW_RE if folded.isascii() else NOTE_TERMS).findall(folded)
    content = [t for t in raw if (len(t) >= MIN_TOKEN or not t.isascii()) and t not in STOPWORDS]
    keep = set(content)
    bigrams = {(raw[i], raw[i + 1]) for i in range(len(raw) - 1)
               if raw[i] in keep and raw[i + 1] in keep}
    trigrams = {tuple(raw[i:i + 3]) for i in range(len(raw) - 2)
                if all(token in keep for token in raw[i:i + 3])}
    return content, bigrams, trigrams


def content_tokens(text):
    """Return ordered content tokens without short terms or stop words."""
    return analyze(text)[0]


def tokens(text):
    """Return a set of content tokens for the original API."""
    return set(content_tokens(text))


def unquote(value):
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in '"\'':
        return value[1:-1]
    return value


def split_front(text):
    """Parse simple front matter with scalar, block list or inline list values. Return metadata and body."""
    meta, body, _offset = split_front_offset(text)
    return meta, body


def split_front_offset(text):
    """Include the one-based line number where the body starts."""
    text = text.replace('\r\n', '\n')
    if not text.startswith('---\n'):
        return {}, text, 1
    end = text.find('\n---', 3)
    if end < 0:
        return {}, text, 1
    block, body = text[4:end], text[end + 4:]
    meta, key = {}, None
    for raw in block.split('\n'):
        if not raw.strip() or raw.lstrip().startswith('#'):
            continue
        item = re.match(r'^\s*-\s+(.*)$', raw)
        if item and key:
            meta.setdefault(key, [])
            if not isinstance(meta[key], list):
                meta[key] = [meta[key]] if meta[key] else []
            meta[key].append(unquote(item.group(1)))
            continue
        pair = re.match(r'^([A-Za-z_][\w-]*)\s*:\s*(.*)$', raw)
        if not pair:
            continue
        key, value = pair.group(1).lower(), pair.group(2).strip()
        if not value:
            meta[key] = []
        elif value.startswith('[') and value.endswith(']'):
            meta[key] = [unquote(v) for v in value[1:-1].split(',') if v.strip()]
        else:
            meta[key] = unquote(value)
    for name in LIST_KEYS:
        value = meta.get(name, [])
        meta[name] = [value] if isinstance(value, str) else list(value)
    body_start = text.count('\n', 0, end + 4) + 1
    return meta, body, body_start


def as_bool(value):
    return fold(value) in ('true', 'yes', '1', 'co')


def as_int(value, default=0):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def as_date(value):
    match = re.match(r'^(\d{4})-(\d{2})-(\d{2})', str(value or '').strip())
    if not match:
        return None
    try:
        return date(*(int(part) for part in match.groups()))
    except ValueError:
        return None


def first_paragraph(body, limit=400):
    lines = [line.strip() for line in body.split('\n')]
    keep = []
    for line in lines:
        if line.startswith('- **') and keep:
            break
        if line and not line.startswith('#'):
            keep.append(line)
        elif keep:
            break
    return ' '.join(keep)[:limit]


def first_heading(body):
    for line in body.split('\n'):
        if line.startswith('#'):
            return line.lstrip('#').strip()
    return ''


def is_inactive(meta, as_of=None):
    """Exclude drafts, expired, superseded and archived documents."""
    if fold(meta.get('status', '')) in INACTIVE_STATUS:
        return True
    for key in ('valid_until', 'expires', 'expiry', 'het_han'):
        until = as_date(meta.get(key))
        if until and as_of and until < as_of:
            return True
    return False


# Document loading

def _body_lines(body, body_start):
    return [(number, text) for number, text in enumerate(body.split('\n'), body_start)
            if text.strip()]


def _first_text_offset(body):
    for number, line in enumerate(body.split('\n')):
        if line.strip() and not line.strip().startswith('#'):
            return number
    return 0


def _doc(path, root, kind, area, meta, body, body_start):
    lines = _body_lines(body, body_start)
    return {
        'kind': kind,
        'area': area,
        'path': path.relative_to(root).as_posix(),
        'job': str(meta.get('job', '') or '').strip(),
        'title': (meta.get('title') or '').strip() or first_heading(body) or path.stem,
        'tags': meta.get('tags', []),
        'triggers': meta.get('triggers', []),
        'symptom': (meta.get('symptom') or meta.get('description') or '').strip()[:200],
        'avoid': (meta.get('avoid') or '').strip(),
        'confidence': fold(meta.get('confidence', '')) or 'med',
        'proof': as_int(meta.get('proof')),
        'applies_to': meta.get('applies_to', []),
        'stale': as_bool(meta.get('stale', '')),
        'status': fold(meta.get('status', '')),
        'updated': str(meta.get('updated', '')),
        'last_used': str(meta.get('last_used', '')),
        'body': first_paragraph(body),
        'line': body_start + _first_text_offset(body),
        'lines': lines,
        'section': '',
    }


def load_lesson(path, root, as_of=None):
    try:
        raw = path.read_text(encoding='utf-8', errors='replace')
    except OSError:
        return None
    meta, body, body_start = split_front_offset(raw)
    kind = fold(meta.get('type', ''))
    if kind in SKIP_TYPES or (kind and kind != 'lesson'):
        return None
    if is_inactive(meta, as_of):
        return None
    return _doc(path, root, 'lesson', 'lessons', meta, body, body_start)


def load_skill(path, root, as_of=None):
    try:
        raw = path.read_text(encoding='utf-8', errors='replace')
    except OSError:
        return None
    meta, body, body_start = split_front_offset(raw)
    if is_inactive(meta, as_of):
        return None
    doc = _doc(path, root, 'skill', 'skills', meta, body, body_start)
    doc['title'] = (meta.get('name') or '').strip() or path.parent.name
    return doc


def load_job(path, root, as_of=None):
    """Read job from front matter or infer it from the subdirectory."""
    try:
        raw = path.read_text(encoding='utf-8', errors='replace')
    except OSError:
        return None
    meta, body, body_start = split_front_offset(raw)
    kind = fold(meta.get('type', ''))
    if kind in SKIP_TYPES or 'index' in path.name.lower():
        return None
    if is_inactive(meta, as_of):
        return None
    doc = _doc(path, root, 'job', 'jobs', meta, body, body_start)
    if not doc['job']:
        parts = doc['path'].split('/')  # brain/jobs/<slug>/<file>.md
        if len(parts) > 3:
            doc['job'] = parts[2]
    return doc


def parse_sections(body, body_start):
    """Split Markdown by heading and keep actual source line numbers."""
    sections, current = [], {'heading': '', 'line': body_start, 'lines': []}
    for number, line in enumerate(body.split('\n'), body_start):
        stripped = line.strip()
        match = re.match(r'^(#{1,6})\s+(.*)$', stripped)
        if match:
            if current['heading'] or current['lines']:
                sections.append(current)
            current = {'heading': match.group(2).strip(), 'line': number, 'lines': []}
        elif stripped:
            current['lines'].append((number, stripped))
    if current['heading'] or current['lines']:
        sections.append(current)
    return sections


def load_context_doc(path, root, kind, as_of=None):
    """Return heading sections from reference documents."""
    try:
        raw = path.read_text(encoding='utf-8', errors='replace')
    except OSError:
        return []
    meta, body, body_start = split_front_offset(raw)
    if is_inactive(meta, as_of):
        return []
    title = (meta.get('title') or '').strip() or first_heading(body) or path.stem
    docs = []
    for section in parse_sections(body, body_start):
        heading = section['heading']
        lead = ' '.join(text for _number, text in section['lines'])[:SECTION_CHARS]
        if not heading and not lead:
            continue
        doc = _doc(path, root, kind, 'brain', meta, body, body_start)
        doc.update({
            'title': heading or title,
            'doc_title': title,
            'symptom': '',
            'tags': meta.get('tags', []),
            'triggers': [],
            'body': lead,
            'line': section['line'],
            'lines': section['lines'] or [(section['line'], heading)],
            'section': heading,
        })
        docs.append(doc)
    return docs


def _inside(path, root):
    try:
        path.resolve().relative_to(root)
    except (ValueError, OSError):
        return False
    return True


def _iter_files(paths, root):
    """Allow regular files under root only. Reject redirected parents and draft-auto."""
    for path in paths:
        try:
            if path.is_symlink() or not path.is_file() or not _inside(path, root):
                continue
            rel = path.relative_to(root)
            if any(part.lower() in BLOCKED_DIRS for part in rel.parts):
                continue
            linked = False
            for parent in path.parents:
                if parent == root:
                    break
                if parent.is_symlink():
                    linked = True
                    break
            if linked:
                continue
        except OSError:
            continue
        yield path


def load_docs(root, include_stale=False, as_of=None):
    """Load current documents without following links or escaping root."""
    docs = []
    lessons = root / LESSONS
    if lessons.is_dir():
        for path in _iter_files(sorted(lessons.glob('*.md')), root):
            doc = load_lesson(path, root, as_of)
            if doc:
                docs.append(doc)
    jobs = root / JOBS
    if jobs.is_dir():
        for path in _iter_files(sorted(jobs.rglob('*.md')), root):
            doc = load_job(path, root, as_of)
            if doc:
                docs.append(doc)
    skills = root / 'skills'
    if skills.is_dir():
        for path in _iter_files(sorted(skills.glob(SKILL_GLOB.replace('skills/**/', '**/'))), root):
            doc = load_skill(path, root, as_of)
            if doc:
                docs.append(doc)
    for folder, kind in CONTEXT_DIRS:
        base = root / folder
        if base.is_dir():
            for path in _iter_files(sorted(base.glob('*.md')), root):
                docs.extend(load_context_doc(path, root, kind, as_of))
    for name, kind in CONTEXT_FILES:
        path = root / name
        if path.is_file() and not path.is_symlink() and _inside(path, root):
            docs.extend(load_context_doc(path, root, kind, as_of))
    if not include_stale:
        docs = [d for d in docs if not d['stale']]
    return docs


# Declarative topic data

def resolve_topics(root=None):
    for candidate in (HERE / TOPICS_NAME, root / TOPICS_NAME if root else None):
        if candidate and candidate.is_file():
            return candidate
    return None


def load_topics(path):
    """Load v2 concept groups without whole-query synonyms."""
    if not path or not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return []
    if not isinstance(data, dict) or not isinstance(data.get('topics'), list):
        return []
    named = {}
    raw_groups = data.get('groups')
    if isinstance(raw_groups, dict):
        for name, terms in raw_groups.items():
            if not isinstance(terms, list):
                continue
            clean_terms = [fold(str(t)) for t in terms if str(t).strip()]
            if clean_terms:
                named[str(name)] = clean_terms

    def resolve(spec):
        if isinstance(spec, list):
            terms = [fold(str(t)) for t in spec if str(t).strip()]
            return terms or None
        if isinstance(spec, str):
            return named.get(spec)
        return None

    clean = []
    for item in data['topics']:
        if not isinstance(item, dict):
            continue
        raw_required = item.get('required_any_groups')
        if not isinstance(raw_required, list) or not raw_required:
            continue
        required = [resolve(spec) for spec in raw_required]
        if any(group is None for group in required):
            continue
        anchors = []
        ok = True
        for spec in item.get('anchor_groups') or []:
            group = resolve(spec)
            if group is None:
                ok = False
                break
            anchors.append(group)
        if not ok:
            continue
        route = [str(r).replace('\\', '/').lstrip('./') for r in item.get('route', []) if str(r)]
        canon = [fold(str(c)) for c in item.get('canonical', []) if str(c).strip()]
        if route:
            clean.append({'id': str(item.get('id', '')), 'label': str(item.get('label', '')),
                          'required': required, 'anchors': anchors,
                          'canonical': canon, 'route': route})
    return clean


def canonical_tokens(topics):
    """Extract distinctive subject terms for a matching topic."""
    out = set()
    for topic in topics or []:
        for phrase in topic.get('canonical', []):
            out |= {t for t in phrase.split() if len(t) >= MIN_TOKEN and t not in STOPWORDS}
    return out


def _phrase_terms(phrase):
    """Normalize accents, hyphens and whitespace into a token sequence."""
    return RAW_RE.findall(fold(phrase))


def _phrase_hit(folded, phrase):
    """Require contiguous tokens regardless of hyphens or spacing."""
    want = ' '.join(_phrase_terms(phrase))
    return bool(want) and f' {want} ' in folded


def _folded_text(text):
    return ' ' + ' '.join(RAW_RE.findall(fold(text))) + ' '


def match_topics(query, topics):
    """Require all independent concept groups in any order. Ignore filler words between groups.    """
    folded = _folded_text(query)
    scored = []
    for order, topic in enumerate(topics):
        if all(any(_phrase_hit(folded, phrase) for phrase in group)
               for group in topic['required']):
            scored.append((-len(topic['required']), order, topic))
    scored.sort(key=lambda item: (item[0], item[1]))
    return [topic for _score, _order, topic in scored]


def _token_seq(text):
    """Preserve token order when checking nearby negation."""
    return RAW_RE.findall(fold(text))


def _phrase_starts(seq, phrase):
    want = tuple(_phrase_terms(phrase))
    if not want:
        return
    width = len(want)
    for start in range(len(seq) - width + 1):
        if tuple(seq[start:start + width]) == want:
            yield start


def _negated(seq, start, window=2):
    """Only preceding negation counts. A trailing question particle does not negate the phrase.    """
    before = seq[max(0, start - window):start]
    return any(token in NEGATORS for token in before)


def _group_hit(seq, group, negation=True):
    for phrase in group:
        for start in _phrase_starts(seq, phrase):
            if not (negation and _negated(seq, start)):
                return True
    return False


def detect_intents(text, intents=INTENTS):
    """Require all mandatory groups and one alternative. Accept any complete gate branch and reject excluded groups.    """
    seq = _token_seq(text)
    if not seq:
        return []
    # A bare status cannot establish resume intent.
    content = content_tokens(text)
    if content and all(token in ('active', 'done') for token in content):
        return []
    out = []
    for intent in intents:
        negation = intent.get('negation', True)
        required = intent.get('require') or []
        if not all(_group_hit(seq, group, negation) for group in required):
            continue
        denied = intent.get('deny') or []
        if any(_group_hit(seq, group, False) for group in denied):
            continue
        gates = intent.get('gate') or []
        if gates and not any(all(_group_hit(seq, group, negation) for group in branch)
                             for branch in gates):
            continue
        alternatives = intent.get('any') or []
        if alternatives and not any(_group_hit(seq, group, negation)
                                    for group in alternatives):
            continue
        if not required and not alternatives:
            continue
        out.append({
            'id': intent['id'], 'label': intent['label'], 'required': [],
            'anchors': intent.get('anchors') or [], 'canonical': intent.get('canonical') or [],
            'route': intent['route'], 'builtin': True,
            'strict_anchors': bool(intent.get('strict_anchors')),
            'snippet_focus': intent.get('snippet_focus') or [],
            'suggest_terms': list(intent.get('suggest_terms') or []),
        })
    return out


def _intent_matches(seq, intent, negation=True):
    """Optionally ignore negation for diagnostics."""
    required = intent.get('require') or []
    if not all(_group_hit(seq, group, negation) for group in required):
        return False
    if any(_group_hit(seq, group, False) for group in intent.get('deny') or []):
        return False
    gates = intent.get('gate') or []
    if gates and not any(all(_group_hit(seq, group, negation) for group in branch)
                         for branch in gates):
        return False
    alternatives = intent.get('any') or []
    if alternatives and not any(_group_hit(seq, group, negation)
                                for group in alternatives):
        return False
    return bool(required or alternatives)


def negated_route_prefixes(text, intents=INTENTS):
    """Block a negated source unless a positive intent also selects it.    """
    seq = _token_seq(text)
    routes = []
    if not seq:
        return routes
    refusal = (seq[0] in NEGATORS
               and (len(seq) < 2 or seq[1] in ('can', 'nen', 'muon', 'phai', 'duoc', 'la')))
    for intent in intents:
        if not intent.get('negated_block'):
            continue
        if _intent_matches(seq, intent, True):
            continue
        if _intent_matches(seq, intent, False):
            routes.extend(intent.get('route') or [])
            continue
        if refusal and any(_group_hit(seq, group, False)
                           for group in intent.get('require') or []):
            routes.extend(intent.get('route') or [])
    positive = {prefix for topic in detect_intents(text, intents)
                for prefix in (topic.get('route') or [])}
    if positive:
        routes = [prefix for prefix in routes if prefix not in positive]
    return routes


def resolve_routes(text, topics=None, builtin=True):
    """Prefer built-in intents with external topics as fallback."""
    if builtin:
        intents = detect_intents(text)
        if intents:
            return intents
    return match_topics(text, topics or [])


def denied_routes(text, intents=INTENTS):
    """Exclude denied sources even on fallback to prevent hardware queries matching memory storage.    """
    seq = _token_seq(text)
    routes = []
    if not seq:
        return routes
    for intent in intents:
        if any(_group_hit(seq, group, False) for group in intent.get('deny') or []):
            routes.extend(intent.get('route') or [])
    return routes


def anchor_terms_in_text(text, topics):
    """Report only anchors present in the line or heading."""
    folded = _folded_text(text)
    terms = []
    for topic in topics or []:
        for group in topic.get('anchors') or []:
            for phrase in group:
                if _phrase_hit(folded, phrase):
                    terms.append(phrase)
    return terms


def _doc_lines(doc, topics=None):
    """Include section headings as source lines for built-in intents."""
    for number, text in doc.get('lines') or []:
        yield number, text
    if any(topic.get('builtin') for topic in topics or []):
        if doc.get('section') and doc.get('line'):
            yield doc['line'], doc['section']


def doc_line_text(doc, number):
    for line_no, text in doc.get('lines') or []:
        if line_no == number:
            return text
    if doc.get('section') and doc.get('line') == number:
        return doc['section']
    return ''



def line_has_anchors(text, anchors):
    """Require a phrase from each anchor group on the same line."""
    folded = _folded_text(text)
    return all(any(_phrase_hit(folded, phrase) for phrase in group) for group in anchors)


def doc_has_anchor_evidence(doc, topics):
    groups = [topic for topic in topics or [] if topic.get('anchors')]
    if not groups:
        return True
    builtin = any(topic.get('builtin') for topic in groups)
    texts = list(doc.get('lines', []))
    if builtin and doc.get('section') and doc.get('line'):
        texts.append((doc['line'], doc['section']))
    for _number, text in texts:
        if any(line_has_anchors(text, topic['anchors']) for topic in groups):
            return True
    return False


def name_parts(doc):
    """Extract distinctive parts of a skill slug."""
    if doc.get('kind') != 'skill':
        return []
    return [token for token in RAW_RE.findall(fold(doc.get('title', '')))
            if len(token) >= MIN_TOKEN and token not in STOPWORDS]


def name_run(doc, query):
    """Find the longest ordered contiguous skill name sequence in the query."""
    parts = name_parts(doc)
    if len(parts) < 2:
        return ()
    best = ()
    for start in range(len(parts)):
        for offset in range(len(query.tokens)):
            end = 0
            while (start + end < len(parts) and offset + end < len(query.tokens)
                   and parts[start + end] == query.tokens[offset + end]):
                end += 1
            if end > len(best):
                best = tuple(parts[start:start + end])
    return best


def precise_entity(doc, query):
    """Require two adjacent distinctive name parts and metadata confirmation using corpus frequencies.    """
    run = name_run(doc, query)
    if len(run) < 2:
        return False
    area = doc.get('area', 'skills')
    if not all(query.token_weight(area, token) >= 1.0 for token in run):
        return False  # Common name parts are insufficient.
    parts = set(name_parts(doc))
    meta_text = ' '.join(list(doc.get('tags') or []) + list(doc.get('triggers') or [])
                         + [doc.get('symptom', '')])
    extra = (set(analyze(meta_text)[0]) & query.token_set) - parts
    return bool(extra)


# Scoring

class Query:
    def __init__(self, text, df_by_area=None):
        self.text = str(text or '')
        self.tokens, self.bigrams, self.trigrams = analyze(self.text)
        self.token_set = set(self.tokens)
        self.df = df_by_area or {}

    def token_weight(self, area, token):
        table = self.df.get(area) or {}
        size = table.get('__n__', 0)
        if not size:
            return 1.0
        share = table.get(token, 0) / size
        if share <= COMMON_SHARE:
            return 1.0
        return max(COMMON_FLOOR, 1.0 - (share - COMMON_SHARE) * 2.0)


def build_df(docs):
    """Count documents containing each token within each area."""
    by_area, seen = {}, {}
    for doc in docs:
        area = doc.get('area', 'lessons')
        table = by_area.setdefault(area, {})
        seen.setdefault(area, set())
        text = ' '.join([doc['title'], ' '.join(doc['tags']), ' '.join(doc['triggers']),
                         doc['symptom'], doc['body']])
        for token in tokens(text):
            if token not in seen[area]:
                seen[area].add(token)
                table[token] = table.get(token, 0) + 1
        table['__n__'] = table.get('__n__', 0) + 1
    return by_area


def field_hit(text, query, weight, area, cap=None, bonus=True, doc_tokens=None):
    """Return score, supported tokens and contiguous phrases. Keep tag and trigger boundaries intact.    """
    if isinstance(text, (list, tuple)):
        total, full, phrases = 0.0, [], set()
        for item in text:
            got, found, hits = field_hit(item, query, weight, area, cap=None, bonus=bonus,
                                         doc_tokens=doc_tokens)
            total += got
            full.extend(found)
            phrases |= hits
        if cap:
            total = min(cap, total)
        return total, sorted(set(full)), phrases
    seq, bigrams, trigrams = analyze(text)
    if not seq:
        return 0.0, [], set()
    matched = set(seq) & query.token_set
    if not matched:
        return 0.0, [], set()
    known = doc_tokens if doc_tokens is not None else set(seq)
    total, full = 0.0, []
    for token in matched:
        value = weight * query.token_weight(area, token)
        owners = {pair for pair in query.bigrams if token in pair}
        partners = {other for pair in owners for other in pair if other != token}
        if partners and not (partners & known):
            value *= ORPHAN_FACTOR  # One shared syllable cannot establish a compound match.
        else:
            full.append(token)
        total += value
    if cap:
        total = min(cap, total)
    phrases = set(query.bigrams & bigrams)
    tri = set(query.trigrams & trigrams)
    phrases |= tri
    if bonus and phrases:
        covered = set()
        for item in tri:
            covered.add(item[:2])
            covered.add(item[1:])
        bi = {p for p in phrases if len(p) == 2 and p not in covered}
        total += PHRASE_BONUS * (2 * len(tri) + len(bi))
    return total, sorted(full), phrases


META_FIELDS = (('trigger', 'triggers', WEIGHTS['trigger']),
               ('tag', 'tags', WEIGHTS['tag']),
               ('symptom', 'symptom', WEIGHTS['symptom']),
               ('title', 'title', WEIGHTS['title']))
FIELD_LABEL = dict(trigger='triggers', tag='tags', symptom='description', title='title',
                   heading='heading', doc_title='document title', body='body')


def weak_fragment_match(doc, query):
    """Detect isolated matches within longer tags or triggers.    """
    if len(query.token_set) < 2:
        return False
    fragments = solid = 0
    for key in ('triggers', 'tags'):
        for item in doc.get(key, []) or []:
            seq, bigrams, trigrams = analyze(item)
            matched = set(seq) & query.token_set
            if not matched:
                continue
            if query.bigrams & bigrams or query.trigrams & trigrams:
                return False  # A complete contiguous phrase suffices.
            if len(seq) >= 2:
                fragments += len(matched)
            else:
                solid += len(matched)  # Retain single-word identifiers.
    return bool(fragments) and not solid


PAUSE_BOUNDARY = frozenset(
    'giua trong khi luc sau truoc tren duoi tai o ve toi voi cua cho de ma va hay hoac'.split())


def _pause_subject_present(group, doc_tokens, doc_seq):
    """Find a contiguous subject phrase around the pause operation."""
    if len(group) == 1:
        return group[0] in doc_tokens
    for left, right in zip(group, group[1:]):
        if f' {left} {right} ' in doc_seq:
            return True
    return False


def _pause_object_missed(query, doc_tokens, doc_seq):
    """Require the actual subject of a pause request to avoid incidental token matches.    """
    raw = RAW_RE.findall(fold(query.text))
    starts = [i for i in range(len(raw) - 1)
              if tuple(raw[i:i + 2]) == PAUSE_PHRASE]
    if not starts:
        return False

    def is_content(token):
        return len(token) >= MIN_TOKEN and token not in STOPWORDS

    groups = []
    for start in starts:
        before = []
        index = start - 1
        while index >= 0 and len(before) < 3 and is_content(raw[index]):
            before.insert(0, raw[index])
            index -= 1
        if before:
            groups.append(before)
            continue
        after = []
        index = start + 2
        while index < len(raw) and len(after) < 3:
            if not is_content(raw[index]) or raw[index] in PAUSE_BOUNDARY:
                break
            after.append(raw[index])
            index += 1
        if after:
            groups.append(after)
    if not groups:
        return False
    return not any(_pause_subject_present(group, doc_tokens, doc_seq) for group in groups)


def _generic_action_target_missed(query, matched_phrases):
    """Strip generic evaluation or check prefixes and require a matching subject bigram when available.    """
    raw = RAW_RE.findall(fold(query.text))
    for prefix in GENERIC_ACTIONS:
        if tuple(raw[:len(prefix)]) != prefix:
            continue
        rest = raw[len(prefix):]
        if rest and rest[0] == 'lai':
            rest = rest[1:]
        _seq, obj_bigrams, _tri = analyze(' '.join(rest))
        if not obj_bigrams:
            return False  # Allow single-word subjects.
        return not (obj_bigrams & matched_phrases)
    return False


def score_doc(doc, query):
    """Return score, evidence and explanation. Zero means insufficient evidence."""
    area = doc.get('area', 'lessons')
    doc_tokens = set()
    doc_parts = []
    for value in (doc.get('title', ''), doc.get('tags', []), doc.get('triggers', []),
                  doc.get('symptom', ''), doc.get('section', ''), doc.get('doc_title', ''),
                  doc.get('body', '')):
        items = value if isinstance(value, (list, tuple)) else [value]
        for text in items:
            doc_tokens |= set(analyze(text)[0])
            doc_parts.append(str(text))
    doc_parts.extend(text for _number, text in doc.get('lines') or [])
    doc_seq = _folded_text(' '.join(doc_parts))
    if _pause_object_missed(query, doc_tokens, doc_seq):
        return 0.0, [], ''
    total = 0.0
    tokens_by_field, phrases_by_field = {}, {}
    for name, key, weight in META_FIELDS:
        if name == 'title' and doc.get('section'):
            continue  # Avoid counting a scored heading twice.
        if name == 'title' and doc['kind'] == 'skill':
            weight = SKILL_NAME_WEIGHT  # Treat a declared skill name as a trigger.
        got, full, hits = field_hit(doc.get(key, ''), query, weight, area,
                                    doc_tokens=doc_tokens)
        total += got
        if full:
            tokens_by_field.setdefault(name, []).extend(full)
        if hits:
            phrases_by_field.setdefault(name, set()).update(hits)
    if doc.get('section'):
        for name, text, weight in (('doc_title', doc.get('doc_title', ''), WEIGHTS['title']),
                                   ('heading', doc['section'], WEIGHTS['heading'])):
            if not text:
                continue
            got, full, hits = field_hit(text, query, weight, area, doc_tokens=doc_tokens)
            total += got
            if full:
                tokens_by_field.setdefault(name, []).extend(full)
            if hits:
                phrases_by_field.setdefault(name, set()).update(hits)
    got, full_body, body_phrases = field_hit(doc.get('body', ''), query, WEIGHTS['body'], area,
                                             cap=BODY_CAP, bonus=False, doc_tokens=doc_tokens)
    total += got
    # A fragment of a long tag or trigger provides weak evidence.
    if not body_phrases and weak_fragment_match(doc, query):
        return 0.0, [], ''
    # Reject generic operation matches without the corresponding subject bigram.
    matched_phrases = set(body_phrases)
    for hits in phrases_by_field.values():
        matched_phrases |= hits
    if _generic_action_target_missed(query, matched_phrases):
        return 0.0, [], ''
    if total <= 0:
        return 0.0, [], ''
    phrase_meta = any(phrases_by_field.get(name) for name in
                      ('trigger', 'tag', 'title', 'heading', 'doc_title', 'symptom'))
    strong = (bool(tokens_by_field.get('trigger')) or bool(tokens_by_field.get('tag'))
              or phrase_meta)
    if not (strong or body_phrases):
        return 0.0, [], ''
    # Reject a lone body phrase below threshold with incomplete query
    # coverage and no metadata confirmation. Rank anchored lines separately.
    covered = {token for phrase in body_phrases for token in phrase}
    if not strong and body_phrases and (query.token_set - covered) and total < PROOF_MIN_BASE:
        return 0.0, [], ''
    if total >= PROOF_MIN_BASE:
        total += min(doc['proof'], 10) * PROOF_WEIGHT
    total *= CONFIDENCE.get(doc['confidence'], 1.0)
    if doc.get('section') and doc['kind'] in ('continuity', 'decision', 'project', 'rules'):
        total *= CONTEXT_FACTOR
    if doc['stale']:
        total *= STALE_FACTOR
    evidence = sorted({token for found in tokens_by_field.values() for token in found})
    return round(total, 2), evidence, explain(tokens_by_field, phrases_by_field,
                                              body_phrases, total)


def explain(tokens_by_field, phrases_by_field, body_phrases, total):
    """Explain lexical matches by phrase, token and field without claiming comprehension."""
    bits = []
    for name in ('trigger', 'tag', 'heading', 'doc_title', 'title', 'symptom'):
        for phrase in sorted(phrases_by_field.get(name, ()), key=len, reverse=True)[:1]:
            bits.append(f'phrase "{" ".join(phrase)}" ({FIELD_LABEL[name]})')
    for name in ('trigger', 'tag', 'heading', 'doc_title', 'title', 'symptom'):
        if phrases_by_field.get(name):
            continue
        for token in tokens_by_field.get(name, [])[:1]:
            bits.append(f'"{token}" ({FIELD_LABEL[name]})')
    if not bits and body_phrases:
        phrase = max(body_phrases, key=len)
        bits.append(f'phrase "{" ".join(phrase)}" (body)')
    text = 'matched ' + ', '.join(bits[:3]) if bits else 'keyword match'
    if total < PROOF_MIN_BASE:
        text += ' (weak evidence)'
    return text[:WHY_MAX]


def load_topics_strict(path):
    """Fail explicitly on a missing or invalid requested topic file."""
    target = Path(path) if path else None
    if not target or not target.is_file():
        raise SystemExit(f'refuse: topic file missing: {path}')
    topics = load_topics(target)
    if not topics:
        raise SystemExit(f'refuse: invalid or empty topic file: {target}')
    return topics


def best_line(doc, query, topics=None):
    """Choose the strongest line satisfying all anchors. Include headings for built-in intents so citations and excerpts agree.    """
    builtin = any(topic.get('builtin') for topic in topics or [])
    strict = any(topic.get('strict_anchors') for topic in topics or [])
    canon = canonical_tokens(topics)
    anchor_sets = [topic['anchors'] for topic in topics or [] if topic.get('anchors')]
    best, best_key = doc.get('line', 0), None
    anchor_best, anchor_value = None, -1.0
    builtin_anchor_best, builtin_anchor_key = None, None
    for number, text in _doc_lines(doc, topics):
        seq, bigrams, _tri = analyze(text)
        found = len(set(seq) & query.token_set) + 3 * len(query.bigrams & bigrams)
        hits = len(anchor_terms_in_text(text, topics)) if builtin else 0
        key = (found, hits, len(set(seq) & canon))
        if best_key is None or key > best_key:
            best, best_key = number, key
        anchored = bool(anchor_sets) and any(
            line_has_anchors(text, anchors) for anchors in anchor_sets)
        if anchored and not builtin and found > anchor_value:
            anchor_best, anchor_value = number, found
        if anchored and builtin:
            anchor_key = (hits, found, key[2]) if strict else key
            if builtin_anchor_key is None or anchor_key > builtin_anchor_key:
                builtin_anchor_best, builtin_anchor_key = number, anchor_key
    if builtin and builtin_anchor_best is not None:
        return builtin_anchor_best
    if not builtin and anchor_best is not None:
        return anchor_best
    return best


def _focused_snippet(text, groups, limit=SNIPPET_MAX):
    """Select a verbatim window around anchors by group priority, coverage and phrase count.    """
    text = str(text or '')
    if not groups or not text:
        return text
    tokens, spans = [], []
    for match in re.finditer(r'[^\W_]+', text, flags=re.UNICODE):
        for part in RAW_RE.findall(fold(match.group(0))):
            tokens.append(part)
            spans.append((match.start(), match.end()))
    if not tokens:
        return text[:limit]
    chunks, start = [], 0
    for match in re.finditer(r'[.!?;]+(?:\s+|$)', text):
        end = match.end()
        if end > start:
            chunks.append((start, end))
        start = end
    if start < len(text):
        chunks.append((start, len(text)))

    def slice_text(left, right):
        return text[left:right].strip()

    best = None
    for first in range(len(chunks)):
        for last in range(first, len(chunks)):
            left, right = chunks[first][0], chunks[last][1]
            if right - left > limit:
                break
            chosen = slice_text(left, right)
            if not chosen:
                continue
            folded = ' ' + ' '.join(RAW_RE.findall(fold(chosen))) + ' '
            covered, hits = [], 0
            for group in groups:
                count = sum(1 for phrase in group if _phrase_hit(folded, phrase))
                covered.append(1 if count else 0)
                hits += count
            if not hits:
                continue
            score = (tuple(covered), hits, -len(chosen))
            if best is None or score > best[0]:
                best = (score, chosen)
    if best is None:
        return text[:limit]
    return best[1][:limit]


def snippet_for(doc, query, line=None, focus=None):
    """Quote at most SNIPPET_MAX characters from the selected line. Return empty if absent and never select another line.    """
    target = best_line(doc, query) if line is None else line
    chosen = doc_line_text(doc, target)
    if not chosen:
        if line is not None:
            return ''
        chosen = doc.get('body', '') or doc.get('symptom', '') or doc.get('title', '')
    chosen = ' '.join(chosen.split())
    if SECRET_RE.search(chosen):
        return '(sensitive text omitted — open the file at this line)'
    if focus:
        chosen = _focused_snippet(chosen, focus)
    return chosen[:SNIPPET_MAX]


def job_allows(doc, slug):
    """Filter by job, reference area or skill tags and path if the job is missing."""
    if not slug:
        return True
    want = fold(slug)
    if fold(doc.get('job', '')) == want:
        return True
    if doc.get('area') == want and not doc.get('job'):
        return True
    if doc['kind'] == 'skill' and not doc.get('job'):
        return (want in {fold(tag) for tag in doc['tags']}
                or want in fold(doc['path']) or want in fold(doc['title']))
    return False


def _line_key(text, query, topics):
    """Prefer query matches, then the number of anchors on the line."""
    seq, bigrams, _tri = analyze(text)
    found = len(set(seq) & query.token_set) + 3 * len(query.bigrams & bigrams)
    return found, len(anchor_terms_in_text(text, topics))


def _rank_intent(candidates, query, routed, limit):
    """Return one strongest line per target. In strict mode require every anchor group on the selected line.    """
    prefixes = [prefix for topic in routed for prefix in topic['route']]
    scoped = [doc for doc in candidates
              if any(doc['path'].startswith(prefix) for prefix in prefixes)]
    if not scoped:
        return []
    strict = any(topic.get('strict_anchors') for topic in routed)
    evidence = [doc for doc in scoped if doc_has_anchor_evidence(doc, routed)]
    pool = evidence if strict else (evidence or scoped)
    best = {}
    anchor_sets = [topic['anchors'] for topic in routed if topic.get('anchors')]
    for doc in pool:
        value, _evidence, _why = score_doc(doc, query)
        line_keys = [(text, _line_key(text, query, routed))
                     for _n, text in _doc_lines(doc, routed)]
        key = max((line_key for _text, line_key in line_keys), default=(0, 0))
        if anchor_sets:
            anchored = [line_key for text, line_key in line_keys
                        if any(line_has_anchors(text, anchors) for anchors in anchor_sets)]
            if strict:
                if not anchored:
                    continue
                key = max(anchored, key=lambda item: (item[1], item[0]))
            elif anchored:
                key = max(anchored)
        total = round(value + INTENT_WEIGHT * min(key[1], 4), 2)
        if strict:
            rank_key = (key[1], key[0], total, -doc.get('line', 0))
        else:
            rank_key = (key[0], key[1], total, -doc.get('line', 0))
        old = best.get(doc['path'])
        if old is None or rank_key > old[0]:
            best[doc['path']] = (rank_key, total, doc)
    rows = sorted(best.values(), key=lambda row: (-row[0][0], -row[0][1], -row[1],
                                                  row[2]['path']))
    return [(total, doc) for _key, total, doc in rows[:max(limit, 0)]]


def rank(docs, query, limit, job=None, min_ratio=DEFAULT_MIN_RATIO, topics=None,
         df_by_area=None, builtin=True):
    q = Query(query, df_by_area or build_df(docs))
    if not q.tokens:
        return []
    # Disabling topics also disables built-in intent exclusions.
    blocked = denied_routes(q.text) if builtin else []
    if builtin:
        blocked.extend(negated_route_prefixes(q.text))
    candidates = [doc for doc in docs if job_allows(doc, job)
                  and not any(doc['path'].startswith(prefix) for prefix in blocked)]
    routed = resolve_routes(q.text, topics, builtin)
    if routed and any(topic.get('builtin') for topic in routed):
        return _rank_intent(candidates, q, routed, limit)
    if routed:
        prefixes = [prefix for topic in routed for prefix in topic['route']]
        scoped = [doc for doc in candidates
                  if any(doc['path'].startswith(prefix) for prefix in prefixes)]
        if not scoped:
            return []  # Return empty when the routed source area is missing.
        if any(topic.get('anchors') for topic in routed):
            evidence = [doc for doc in scoped if doc_has_anchor_evidence(doc, routed)]
            if not evidence:
                return []  # Skip sources without a fully anchored line.
            scoped = evidence
        candidates = scoped
    canon = canonical_tokens(routed)
    need_anchor = any(topic.get('anchors') for topic in routed)
    scored = []
    for doc in candidates:
        value, _evidence, _why = score_doc(doc, q)
        anchored = need_anchor and doc_has_anchor_evidence(doc, routed)
        if value >= MIN_SCORE or anchored:
            overlap = 0
            if canon:
                text = ' '.join([doc['title'], ' '.join(doc['tags']), ' '.join(doc['triggers']),
                                 doc.get('symptom', ''), doc.get('body', '')])
                overlap = len(canon & set(analyze(text)[0]))
            scored.append((value, overlap, anchored, doc))
    scored.sort(key=lambda pair: (not pair[2], -pair[0], -pair[1], pair[3]['path'],
                                  pair[3].get('line', 0)))
    if scored and precise_entity(scored[0][3], q):
        others = [pair[0] for pair in scored if not precise_entity(pair[3], q)]
        if others and scored[0][0] >= PRECISE_LEAD * max(others):
            scored = [pair for pair in scored if precise_entity(pair[3], q)]
    if scored and min_ratio > 0:
        floor = max(MIN_SCORE, scored[0][0] * min_ratio)
        scored = [pair for pair in scored if pair[2] or pair[0] >= floor]
    # Return one line per file across sections.
    unique, seen_paths = [], set()
    for pair in scored:
        path = pair[3]['path']
        if path in seen_paths:
            continue
        seen_paths.add(path)
        unique.append(pair)
    return [(value, doc) for value, _overlap, _anchored, doc in unique[:max(limit, 0)]]


def short(value, limit=110):
    text = ' '.join(str(value or '').split())
    return text if len(text) <= limit else text[:limit - 1] + '…'


def row_payload(doc, query, value, topics=None, builtin=True):
    """Return a machine-readable result with a source location and short explanation."""
    q = query if isinstance(query, Query) else Query(query)
    why = score_doc(doc, q)[2]
    routed = resolve_routes(q.text, topics, builtin)
    if routed and any(doc['path'].startswith(p) for topic in routed for p in topic['route']):
        if any(topic.get('builtin') for topic in routed):
            line_now = best_line(doc, q, routed)
            terms = anchor_terms_in_text(doc_line_text(doc, line_now), routed)
            note = 'matched intent: ' + routed[0]['label']
            if terms:
                note += ' · neo ' + ', '.join(f'"{term}"' for term in terms[:3])
            elif line_now == doc.get('line') and doc.get('section'):
                note += ' · section heading (no direct anchor line)'
            why = (why + ' · ' + note if why else note)[:WHY_MAX + 60]
        else:
            why = (why + ' · topic: ' + routed[0]['label'])[:WHY_MAX + 60]
    line = best_line(doc, q, routed)
    focus = None
    for topic in routed or []:
        if topic.get('snippet_focus') and any(doc['path'].startswith(prefix)
                                              for prefix in topic.get('route') or []):
            focus = topic['snippet_focus']
            break
    return {
        'kind': doc['kind'], 'path': doc['path'], 'job': doc.get('job', ''),
        'title': doc['title'], 'score': value,
        'confidence': doc['confidence'], 'proof': doc['proof'],
        'avoid': doc.get('avoid', ''), 'symptom': doc.get('symptom', ''),
        'tags': doc['tags'], 'triggers': doc['triggers'],
        'applies_to': doc['applies_to'], 'stale': doc['stale'],
        'updated': doc['updated'], 'last_used': doc['last_used'],
        'area': doc.get('area', ''), 'section': doc.get('section', ''),
        'line': line, 'why': why, 'snippet': snippet_for(doc, q, line, focus=focus),
    }


def _render_experience_lines(experience):
    """Return complete suggestion lines or a single status warning on failure."""
    if not isinstance(experience, dict):
        return []
    status = experience.get('status')
    if status == 'ok':
        items = experience.get('items')
        if not isinstance(items, list):
            return []
        lines = []
        for item in items:
            if isinstance(item, dict) and isinstance(item.get('text'), str) and item['text'].strip():
                lines.append('  - ' + item['text'].strip())
        if not lines:
            return []
        return (['Suggested lessons (advisory only, approved=false):']
                + lines)
    if status in ('error', 'unavailable', 'invalid'):
        return ['Lessons: %s — records hidden, suggestions unavailable.' % status]
    return []


def _render_experience_text(experience):
    lines = _render_experience_lines(experience)
    return '\n'.join(lines)


def render_text(results, max_chars, query='', topics=None, builtin=True, experience=None):
    q = query if isinstance(query, Query) else Query(query)
    lines = []
    for value, doc in results:
        row = row_payload(doc, q, value, topics, builtin)
        parts = [f"[{doc['kind']}] {doc['path']}:{row['line']}"]
        if doc.get('job'):
            parts[0] += f" | job={doc['job']}"
        elif doc.get('area'):
            parts[0] += f" | area={doc['area']}"
        parts[0] += f" | confidence={doc['confidence']} proof={doc['proof']}"
        if row['avoid']:
            parts.append('Avoid: ' + short(row['avoid']))
        if row['symptom']:
            parts.append('Signals: ' + short(row['symptom']))
        if row['why']:
            parts.append('Matched because: ' + short(row['why'], 140))
        if row['snippet']:
            parts.append('Excerpt: ' + short(row['snippet'], SNIPPET_MAX))
        lines.append(' | '.join(parts))
    text = '\n'.join(lines)
    if len(text) > max_chars:
        text = text[:max_chars].rstrip()
    exp_lines = _render_experience_lines(experience)
    if not exp_lines or len(text) >= max_chars:
        return text
    status = experience.get('status') if isinstance(experience, dict) else None
    if status != 'ok':
        line = exp_lines[0]
        return text + '\n' + line if len(text) + 1 + len(line) <= max_chars else text
    header, items = exp_lines[0], exp_lines[1:]
    chosen = []
    for item in items:
        candidate = '\n'.join([header] + chosen + [item])
        if len(text) + 1 + len(candidate) <= max_chars:
            chosen.append(item)
    if not chosen:
        return text
    return text + '\n' + '\n'.join([header] + chosen)


def _redirected(path):
    try:
        info = os.lstat(str(path))
    except OSError:
        return True
    reparse = getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0)
    return bool(stat.S_ISLNK(info.st_mode)
                or getattr(info, 'st_file_attributes', 0) & reparse)


def load_quality():
    """Load only the trusted adjacent quality.py. Return the module and status."""
    path = HERE / 'quality.py'
    try:
        if _redirected(path) or not path.is_file():
            return None, 'missing'
    except OSError:
        return None, 'missing'
    real_dir = os.path.normcase(os.path.realpath(str(HERE)))
    real = os.path.normcase(os.path.realpath(str(path)))
    if os.path.dirname(real) != real_dir:
        return None, 'missing'
    try:
        spec = importlib.util.spec_from_file_location('_recall_quality', path)
        if spec is None or spec.loader is None:
            return None, 'error'
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        if not callable(getattr(module, 'run', None)):
            return None, 'invalid'
        return module, 'ok'
    except Exception:
        return None, 'error'


def _experience_item(entry):
    """Show only verified safe fields and a concise warning."""
    if not isinstance(entry, dict):
        return None
    source = entry.get('source')
    if not isinstance(source, str) or not source.strip():
        task = entry.get('task')
        source = 'work/learning/%s.json' % task if isinstance(task, str) and task else ''
    revision = entry.get('revision')
    evidence = entry.get('evidence_revisions')
    evidence_rev = entry.get('evidence_rev')
    action, limits = entry.get('action'), entry.get('limits')
    if (not source or not isinstance(action, str) or not action.strip()
            or not isinstance(limits, str) or not limits.strip()):
        return None
    if (not isinstance(revision, int) or isinstance(revision, bool) or revision <= 0
            or not isinstance(evidence, list) or not evidence
            or not all(isinstance(rev, int) and not isinstance(rev, bool) and rev > 0
                       for rev in evidence)
            or len(set(evidence)) != len(evidence)
            or any(rev > revision for rev in evidence)
            or not isinstance(evidence_rev, int) or isinstance(evidence_rev, bool)
            or evidence_rev <= 0
            or evidence_rev != max(evidence)):
        return None
    if entry.get('approved') is not False:
        return None
    action_text = ' '.join(action.split())
    text = ('%s · rev %s · evidence %s · action: %s · limits: %s · '
            'advisory only. Read the original source and its limits '
            'before use. approved=false. Rules and permissions remain unchanged.'
            % (source, revision, evidence, action_text, short(limits, 80)))
    return {'source': source, 'action': action, 'limits': limits,
            'revision': revision, 'evidence_revisions': list(evidence),
            'approved': False, 'text': text}


def _route_matches(path, routes):
    """Match the exact target file or a descendant of the target directory."""
    target = str(path or '').replace('\\', '/')
    for prefix in routes or []:
        base = str(prefix or '').replace('\\', '/').rstrip('/')
        if base and (target == base or target.startswith(base + '/')):
            return True
    return False


def experience_report(root, query_text, results, topics=None, builtin=True,
                      allow_current=True):
    """Call quality.run for expanded handoff terms only after verifying the expected rule source and anchor line.    """
    if not allow_current:
        return {'status': 'skipped', 'items': []}
    routed = resolve_routes(query_text, topics, builtin)
    q = query_text if isinstance(query_text, Query) else Query(query_text)
    matched = []
    for topic in routed or []:
        terms = topic.get('suggest_terms') or []
        if not terms:
            continue
        routes = topic.get('route') or []
        anchors = topic.get('anchors') or []
        hit = False
        for _value, doc in results:
            if not _route_matches(doc.get('path', ''), routes):
                continue
            line = best_line(doc, q, routed)
            text = doc_line_text(doc, line)
            if anchors and (not text or not line_has_anchors(text, anchors)):
                continue
            hit = True
            break
        if hit:
            matched.append(topic)
    if not matched:
        return {'status': 'skipped', 'items': []}
    terms = []
    for topic in matched:
        for term in topic.get('suggest_terms') or []:
            if term not in terms:
                terms.append(term)
    expanded = ' '.join(terms).strip()
    module, state = load_quality()
    if module is None:
        status = ('unavailable' if state == 'missing'
                  else 'invalid' if state == 'invalid' else 'error')
        return {'status': status, 'items': []}
    try:
        report = module.run(root, suggest=expanded, require_phrases=terms)
    except Exception:
        return {'status': 'error', 'items': []}
    if not isinstance(report, dict):
        return {'status': 'invalid', 'items': []}
    suggest = report.get('suggest')
    data = report.get('data')
    if not isinstance(suggest, dict) or not isinstance(data, dict):
        return {'status': 'invalid', 'items': []}
    if not isinstance(report.get('strict_fail'), bool):
        return {'status': 'invalid', 'items': []}
    if report.get('strict_fail') or data.get('ok') is False or data.get('invalid'):
        return {'status': 'invalid' if data.get('invalid') else 'error', 'items': []}
    raw_status = suggest.get('status')
    if not isinstance(raw_status, str):
        return {'status': 'invalid', 'items': []}
    if raw_status == 'ok':
        entries = suggest.get('items')
        if not isinstance(entries, list) or not entries:
            return {'status': 'invalid', 'items': []}
        items = []
        for entry in entries:
            projected = _experience_item(entry)
            if projected is None:
                return {'status': 'invalid', 'items': []}
            items.append(projected)
        if not items:
            return {'status': 'invalid', 'items': []}
        return {'status': 'ok', 'items': items}
    if raw_status == 'empty':
        return {'status': 'empty', 'items': []}
    if raw_status == 'unavailable':
        return {'status': 'unavailable', 'items': []}
    if raw_status == 'invalid':
        return {'status': 'invalid', 'items': []}
    if data.get('invalid'):
        return {'status': 'invalid', 'items': []}
    return {'status': 'error', 'items': []}


def render_json(query, results, refused=False, reason='', topics=None, builtin=True,
                experience=None):
    q = query if isinstance(query, Query) else Query(query)
    if not isinstance(experience, dict):
        experience = {'status': 'skipped', 'items': []}
    return json.dumps({
        'query': q.text, 'count': len(results), 'refused': refused or not results,
        'reason': reason,
        'results': [row_payload(doc, q, value, topics, builtin) for value, doc in results],
        'experience': {'status': experience.get('status', 'error'),
                       'items': experience.get('items') if isinstance(experience.get('items'), list) else []},
    }, ensure_ascii=False, indent=2)


def _doc_text(doc):
    parts = [doc.get('title', ''), doc.get('doc_title', ''), ' '.join(doc.get('tags') or []),
             ' '.join(doc.get('triggers') or []), doc.get('symptom', ''), doc.get('body', ''),
             doc.get('section', '')]
    parts.extend(text for _number, text in doc.get('lines') or [])
    return ' '.join(part for part in parts if part)


def _doc_tokens(doc):
    return set(analyze(_doc_text(doc))[0])


def _domain(doc):
    """Use the declared job or a directory proxy. Never pair sources from the same area.    """
    job = fold(str(doc.get('job', '') or '')).strip()
    if job:
        slug = '-'.join(RAW_RE.findall(job))
        if slug:
            return 'job:' + slug
    parts = str(doc.get('path', '')).split('/')
    if len(parts) >= 2 and parts[0] in ('brain', 'skills'):
        return '/'.join(parts[:2])
    return parts[0] if parts else ''


def _body_key(doc):
    return ' '.join(' '.join(RAW_RE.findall(fold(text)))
                    for _number, text in doc.get('lines') or [])


def _same_content(a, b, tokens_a=None, tokens_b=None, key_a=None, key_b=None):
    """Treat copies with different front matter as one source. Reuse precomputed tokens and body.    """
    ta = _doc_tokens(a) if tokens_a is None else tokens_a
    tb = _doc_tokens(b) if tokens_b is None else tokens_b
    if not ta or not tb:
        return True
    inter = len(ta & tb)
    union = len(ta | tb)
    if union and inter / union >= DUP_JACCARD:
        return True
    if inter / min(len(ta), len(tb)) >= DUP_CONTAINMENT:
        return True
    body_a = _body_key(a) if key_a is None else key_a
    body_b = _body_key(b) if key_b is None else key_b
    return bool(body_a) and body_a == body_b


def _bridge_token_ok(token):
    return (token not in BOILERPLATE_TOKENS and token not in STOPWORDS
            and len(token) >= MIN_TOKEN)


def _bridge_line(doc, shared, query_tokens, topics, lines=None):
    """Find the source line contributing most bridge phrases, favoring query terms."""
    if lines is None:
        lines = [(number, text, set(analyze(text)[0]))
                 for number, text in _doc_lines(doc, topics)]
    best, best_key = None, None
    for number, text, line_tokens in lines:
        found = line_tokens & shared
        if not found:
            continue
        key = (len(found & query_tokens), len(found), -number)
        if best_key is None or key > best_key:
            best_key = key
            best = {'line': number, 'text': text, 'terms': found}
    return best


def _strong_bridge(related, df):
    """Require two relevant terms or one rare or sufficiently long term."""
    if len(related) >= 2:
        return True
    if len(related) == 1:
        term = next(iter(related))
        return df.get(term, 0) <= 2 and len(term) >= 6
    return False


def _safe_snippet(text):
    chosen = ' '.join(str(text or '').split())
    if SECRET_RE.search(chosen):
        return '(sensitive text omitted — open the file at this line)'
    return chosen[:SNIPPET_MAX]


# Literal query fallback for --discover

def phrase_word(token):
    """Require a meaningful anchor of sufficient length without boilerplate."""
    return (len(token) >= MIN_TOKEN and token not in STOPWORDS
            and token not in BOILERPLATE_TOKENS)


def query_phrases(text):
    """Extract contiguous phrases of two to four words with meaningful endpoints and at least two substantive words.    """
    raw = RAW_RE.findall(fold(text))
    phrases, seen = [], set()
    for size in range(PHRASE_MIN_WORDS, PHRASE_MAX_WORDS + 1):
        for start in range(len(raw) - size + 1):
            window = tuple(raw[start:start + size])
            if window in seen:
                continue
            seen.add(window)
            words = [token for token in window if phrase_word(token)]
            if len(words) < 2:
                continue
            if not (phrase_word(window[0]) and phrase_word(window[-1])):
                continue
            phrases.append(window)
    return phrases


def _link_free(text):
    """Remove paths and link targets so file slugs cannot create matches."""
    text = re.sub(r'!\[[^\]]*\]\([^)]*\)', ' ', str(text or ''))
    text = re.sub(r'\[\[[^\]]*\]\]', ' ', text)
    text = re.sub(r'\[([^\]]*)\]\([^)]*\)', r' \1 ', text)
    text = re.sub(r'(?:https?://|www\.)\S+', ' ', text)
    text = re.sub(r'\S*/\S*', ' ', text)
    text = re.sub(r'\S+\.(?:md|markdown|json|py|sh|cmd|vbs|html?|txt)\b', ' ', text,
                  flags=re.IGNORECASE)
    return text


def _seq_has(seq, phrase):
    """Require consecutive terms in order without gaps."""
    width = len(phrase)
    if not width or width > len(seq):
        return False
    head = phrase[0]
    for start in range(len(seq) - width + 1):
        if seq[start] == head and tuple(seq[start:start + width]) == phrase:
            return True
    return False


def _line_rows(doc, topics=None):
    """Tokenize actual lines and skip link-only index entries."""
    rows, seen = [], set()
    extra = []
    if doc.get('section') and doc.get('line'):
        extra.append((doc['line'], doc['section']))
    for number, text in list(_doc_lines(doc, topics)) + extra:
        if number in seen:
            continue
        seen.add(number)
        payload = ' '.join(str(text or '').split())
        seq = tuple(RAW_RE.findall(fold(_link_free(payload))))
        if len([token for token in seq if phrase_word(token)]) < 2:
            continue
        rows.append((number, payload, seq))
    return rows


INDEX_STEMS = frozenset(('index', 'readme', 'moc', 'toc', 'summary'))


def _index_doc(doc):
    stem = str(doc.get('path', '')).rsplit('/', 1)[-1].rsplit('.', 1)[0].lower()
    return stem in INDEX_STEMS


def _side_line(phrase_lines, shared):
    """Return the line number, text and shared phrases for the strongest line."""
    candidates = {}
    for phrase in shared:
        line = phrase_lines.get(phrase)
        if line:
            candidates.setdefault(line[0], line)
    best = None
    for number, text in candidates.values():
        seq = set(RAW_RE.findall(fold(_link_free(text))))
        covered = [phrase for phrase in shared if set(phrase) <= seq]
        key = (len(covered), sum(len(phrase) for phrase in covered), -number)
        if best is None or key > best[0]:
            best = (key, number, text, covered)
    return best


def discover_phrase_pairs(docs, query, limit=5, topics=None, tokens_by_doc=None,
                          key_by_doc=None, domain_by_doc=None):
    """If token bridging fails, match exact contiguous phrases from the normalized query across two sources.    """
    q = Query(query)
    phrases = query_phrases(q.text)
    if not phrases:
        return []
    hits = {phrase: [] for phrase in phrases}
    for doc in docs:
        if _index_doc(doc):
            continue
        rows = _line_rows(doc, topics)
        if not rows:
            continue
        for phrase in phrases:
            for number, text, seq in rows:
                if _seq_has(seq, phrase):
                    hits[phrase].append((doc, number, text))
                    break

    grouped = {}
    usable = {phrase: found for phrase, found in hits.items() if len(found) >= 2}
    # Use the longest phrase that connects two sources.
    # Keep shorter phrases when the full phrase occurs in only one source.
    usable = {phrase: found for phrase, found in usable.items()
              if not any(phrase != other and _seq_has(other, phrase) for other in usable)}
    for phrase, found in usable.items():
        for index in range(len(found)):
            left, left_line, _left_text = found[index]
            for right, right_line, _right_text in found[index + 1:]:
                if left['path'] == right['path']:
                    continue
                left_domain = (domain_by_doc or {}).get(id(left)) or _domain(left)
                right_domain = (domain_by_doc or {}).get(id(right)) or _domain(right)
                if left_domain == right_domain:
                    continue
                pair_key = tuple(sorted((left['path'], right['path'])))
                entry = grouped.setdefault(pair_key, {'left': left, 'right': right,
                                                     'phrases': {}})
                entry['phrases'].setdefault(phrase, {})
                entry['phrases'][phrase].setdefault('left', (left_line, _left_text))
                entry['phrases'][phrase].setdefault('right', (right_line, _right_text))

    pairs = []
    for entry in grouped.values():
        left, right = entry['left'], entry['right']
        if _same_content(left, right, tokens_a=(tokens_by_doc or {}).get(id(left)),
                         tokens_b=(tokens_by_doc or {}).get(id(right)),
                         key_a=(key_by_doc or {}).get(id(left)),
                         key_b=(key_by_doc or {}).get(id(right))):
            continue
        shared = list(entry['phrases'])
        shared = [phrase for phrase in shared
                  if not any(phrase != other and _seq_has(other, phrase) for other in shared)]
        words = {token for phrase in shared for token in phrase}
        if len(shared) < 1 or len(words) < 2:
            continue
        left_line = _side_line({p: entry['phrases'][p]['left'] for p in shared}, shared)
        right_line = _side_line({p: entry['phrases'][p]['right'] for p in shared}, shared)
        if not left_line or not right_line:
            continue
        left_terms = sorted({token for phrase in left_line[3] for token in phrase})
        right_terms = sorted({token for phrase in right_line[3] for token in phrase})
        if not left_terms or not right_terms:
            continue
        strength = (len(shared), max(len(phrase) for phrase in shared),
                    len(words & q.token_set))
        pairs.append((strength, {
            'sources': [
                {
                    'path': left['path'], 'kind': left['kind'],
                    'domain': _domain(left),
                    'line': left_line[1],
                    'snippet': _safe_snippet(left_line[2]),
                    'contributes': left_terms,
                },
                {
                    'path': right['path'], 'kind': right['kind'],
                    'domain': _domain(right),
                    'line': right_line[1],
                    'snippet': _safe_snippet(right_line[2]),
                    'contributes': right_terms,
                },
            ],
            'method': 'phrase',
            'bridge_phrases': [' '.join(phrase) for phrase in shared],
            'bridge_terms': sorted(words),
            'query_terms': sorted(words & q.token_set),
            'why': ('two lines from different paths and areas share the exact phrase '
                    + ', '.join(f'"{phrase}"' for phrase in [' '.join(p) for p in shared][:3])
                    + ' (from the query)'),
            'suggestion': 'consider linking these passages by their shared phrase (suggestion only)',
            'refutation': ('Reject if (1) the files duplicate content, (2) the phrase consists of '
                           'stop words or boilerplate or occurs in a link or path, or (3) the lines '
                           'use different meanings. Read both source lines before approval.'),
            'status': 'proposed', 'approved': False,
        }))
    pairs.sort(key=lambda item: item[0], reverse=True)
    return [pair for _strength, pair in pairs[:max(limit, 0)]]



def discover_pairs(docs, query, limit=5, topics=None):
    """Return proposed pairs and gaps from actual lines without writing or approving links.    """
    q = Query(query)
    if not q.token_set:
        return [], 'gap: empty query or only stop words — no evidence for pairing.'
    docs = list(docs)
    df, tokens_by_doc, key_by_doc, domain_by_doc, query_hits = {}, {}, {}, {}, {}
    for doc in docs:
        ident = id(doc)
        cached = _doc_tokens(doc)              # Tokenize each document once.
        tokens_by_doc[ident] = cached
        key_by_doc[ident] = _body_key(doc)     # Scan each body once.
        domain_by_doc[ident] = _domain(doc)
        query_hits[ident] = {token for token in cached & q.token_set
                             if _bridge_token_ok(token)}
        for token in cached:
            df[token] = df.get(token, 0) + 1
    size = max(len(docs), 1)
    max_df = min(BRIDGE_MAX_DF, max(2, int(size * 0.2)))
    line_cache, seen_pairs = {}, set()

    def cached_lines(doc):
        """Tokenize lines once per document and reuse across pairs."""
        ident = id(doc)
        if ident not in line_cache:
            line_cache[ident] = [(number, text, set(analyze(text)[0]))
                                 for number, text in _doc_lines(doc, topics)]
        return line_cache[ident]

    pairs = []
    for index, left in enumerate(docs):
        left_id = id(left)
        if not query_hits[left_id]:
            continue
        for right in docs[index + 1:]:
            right_id = id(right)
            # Filter by query tokens before checking duplicates and building bridges.
            if not query_hits[left_id] & query_hits[right_id]:
                continue
            if left['path'] == right['path'] or domain_by_doc[left_id] == domain_by_doc[right_id]:
                continue
            pair_key = (left['path'], right['path'])
            if pair_key in seen_pairs:
                continue
            if _same_content(left, right, tokens_a=tokens_by_doc[left_id],
                             tokens_b=tokens_by_doc[right_id],
                             key_a=key_by_doc[left_id], key_b=key_by_doc[right_id]):
                continue
            shared = {token for token in tokens_by_doc[left_id] & tokens_by_doc[right_id]
                      if _bridge_token_ok(token) and 2 <= df.get(token, 0) <= max_df}
            if not shared:
                continue
            left_line = _bridge_line(left, shared, q.token_set, topics, cached_lines(left))
            right_line = _bridge_line(right, shared, q.token_set, topics, cached_lines(right))
            if not left_line or not right_line:
                continue
            common = left_line['terms'] & right_line['terms'] & shared
            related = common & q.token_set
            if not _strong_bridge(related, df):
                continue
            strength = (len(related), len(common), -sum(df.get(t, 0) for t in common))
            seen_pairs.add(pair_key)
            pairs.append((strength, {
                'sources': [
                    {
                        'path': left['path'], 'kind': left['kind'],
                        'domain': domain_by_doc[left_id],
                        'line': left_line['line'],
                        'snippet': _safe_snippet(left_line['text']),
                        'contributes': sorted(left_line['terms'] & common),
                    },
                    {
                        'path': right['path'], 'kind': right['kind'],
                        'domain': domain_by_doc[right_id],
                        'line': right_line['line'],
                        'snippet': _safe_snippet(right_line['text']),
                        'contributes': sorted(right_line['terms'] & common),
                    },
                ],
                'bridge_terms': sorted(common),
                'query_terms': sorted(related),
                'why': ('two lines from different paths and areas share a connecting phrase '
                        + ', '.join(f'"{term}"' for term in sorted(common)[:4])),
                'suggestion': 'consider linking these passages by this phrase (suggestion only)',
                'refutation': ('Reject if (1) the files duplicate content, (2) the connecting phrase '
                               'contains only boilerplate or common words, or (3) the lines '
                               'use different meanings. Read both source lines before approval.'),
                'status': 'proposed', 'approved': False,
            }))
    pairs.sort(key=lambda item: item[0], reverse=True)
    result = [pair for _strength, pair in pairs[:max(limit, 0)]]
    if result:
        return result, ''
    # When rare tokens fail to connect sources,
    # try literal query phrases of two to four words.
    fallback = discover_phrase_pairs(docs, query, limit=limit, topics=topics,
                                     tokens_by_doc=tokens_by_doc, key_by_doc=key_by_doc,
                                     domain_by_doc=domain_by_doc)
    if fallback:
        return fallback, ''
    return [], ('gap: insufficient evidence across distinct paths and areas. '
                'Excluded duplicates, same-area pairs and boilerplate. '
                'Also checked exact query phrases of two to four words.')


DISCOVER_LIMITS = (
    'suggestions only. No approval or file writes. Exclude same-path and same-area pairs, '
    'duplicates and boilerplate. Use the declared job as the area when available, '
    'otherwise use a directory proxy. Replace sensitive passages '
    'with a warning. If token matching fails, try exact query phrases of two '
    'to four words. Skip stop words, boilerplate, link-only lines and index files.')


def render_discover_json(query, pairs, gap, elapsed_ms=0.0, limits=DISCOVER_LIMITS, scope=''):
    return json.dumps({
        'query': str(query or ''), 'mode': 'discover', 'count': len(pairs),
        'refused': not pairs, 'reason': '' if pairs else 'gap', 'gap': gap,
        'approved': False, 'elapsed_ms': round(max(float(elapsed_ms or 0.0), 0.0), 1),
        'limits': limits + (f'; {scope}' if scope else ''),
        'pairs': pairs,
    }, ensure_ascii=False, indent=2)


def render_discover_text(pairs, gap, elapsed_ms=0.0, limits=DISCOVER_LIMITS):
    if not pairs:
        return (f'discover: {gap} ({float(elapsed_ms or 0.0):.0f} ms)'
                f'\n  Limits: {limits}')
    lines = []
    for index, pair in enumerate(pairs, 1):
        bridge = pair.get('bridge_phrases') or [' '.join(pair['bridge_terms'])]
        lines.append(f"discover {index} (proposed, pending approval) · bridge: "
                     + ' · '.join(bridge))
        for source in pair['sources']:
            lines.append(f"  {source['path']}:{source['line']} · contributes "
                         + ', '.join(source['contributes']))
            lines.append(f"    Excerpt: {source['snippet']}")
        lines.append('  Reject if: ' + pair['refutation'])
    lines.append(f"discover: {len(pairs)} pairs (suggestions only) · {float(elapsed_ms or 0.0):.0f} ms")
    lines.append('  Limits: ' + limits)
    return '\n'.join(lines)


def resolve_root(value):
    root = Path(value).expanduser() if value else DEFAULT_ROOT
    if not root.is_absolute():
        raise SystemExit('refuse: --root requires an absolute path.')
    if root.is_symlink() or root.resolve() != root:
        raise SystemExit(f'refuse: {root} is redirected (symlink/junction). Read blocked.')
    if not root.is_dir():
        raise SystemExit(f'refuse: repository directory missing: {root}')
    return root


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog='recall.py',
        description='Find relevant lessons, conventions and environment rules.')
    parser.add_argument('query', help='Task description or keywords')
    parser.add_argument('--root', help='Workspace root (defaults to the project containing tools/continuity)')
    parser.add_argument('--limit', type=int, default=5)
    parser.add_argument('--max-chars', type=int, default=1500)
    parser.add_argument('--job', help='Limit results to this category')
    parser.add_argument('--min-ratio', type=float, default=DEFAULT_MIN_RATIO,
                        help='Minimum score relative to the best result (0 disables filtering)')
    parser.add_argument('--include-stale', action='store_true',
                        help='Include stale lessons while excluding superseded or expired entries')
    parser.add_argument('--as-of', help='Evaluate expiration on YYYY-MM-DD (default today)')
    parser.add_argument('--topics', help='Topic file (defaults to context_topics.json beside this script)')
    parser.add_argument('--no-topics', action='store_true', help='Disable topic routing')
    parser.add_argument('--discover', action='store_true',
                        help='Suggest pairs of documents linked by phrases for review')
    parser.add_argument('--json', action='store_true', help='Output JSON')
    args = parser.parse_args(argv)
    root = resolve_root(args.root)
    if not 0.0 <= args.min_ratio <= 1.0:
        raise SystemExit('refuse: --min-ratio must be between 0 and 1')
    if args.as_of is not None:
        if not re.fullmatch(r'\d{4}-\d{2}-\d{2}', str(args.as_of).strip()):
            raise SystemExit('refuse: --as-of must use YYYY-MM-DD')
        as_of = as_date(args.as_of)
        if as_of is None:
            raise SystemExit('refuse: invalid date for --as-of (%s)' % args.as_of)
    else:
        as_of = date.today()
    docs = load_docs(root, include_stale=args.include_stale, as_of=as_of)
    if args.discover:
        started = time.perf_counter()
        scoped = [doc for doc in docs if job_allows(doc, args.job)]
        pairs, gap = discover_pairs(scoped, args.query, limit=max(args.limit, 0))
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        scope = ('scope: ' + (f'only job {args.job}' if args.job else 'all jobs')
                 + f', {len(scoped)}/{len(docs)} documents')
        if args.json:
            print(render_discover_json(args.query, pairs, gap, elapsed_ms=elapsed_ms,
                                       scope=scope))
        else:
            print(render_discover_text(pairs, gap, elapsed_ms=elapsed_ms))
        return 0
    builtin = not args.no_topics
    if args.no_topics:
        topics = []
    elif args.topics:
        topics = load_topics_strict(Path(args.topics))
    else:
        topics = load_topics(resolve_topics(root))
    df_by_area = build_df(docs)
    query = Query(args.query, df_by_area)
    results = rank(docs, args.query, args.limit, job=args.job,
                   min_ratio=args.min_ratio, topics=topics, df_by_area=df_by_area,
                   builtin=builtin)
    allow_current = not (args.as_of or args.include_stale or args.no_topics or args.job)
    if args.json:
        reason = '' if results else ('empty_query' if not query.token_set
                                     else 'insufficient_evidence')
        experience = experience_report(root, args.query, results, topics, builtin,
                                       allow_current=allow_current)
        print(render_json(query, results, refused=not results, reason=reason, topics=topics,
                          builtin=builtin, experience=experience))
        return 0
    if not results:
        print('recall: no matching lessons or skills.')
        return 0
    experience = experience_report(root, args.query, results, topics, builtin,
                                   allow_current=allow_current)
    print(render_text(results, max(args.max_chars, 40), query, topics, builtin,
                      experience=experience))
    return 0


if __name__ == '__main__':
    for stream in (sys.stdout, sys.stderr):
        getattr(stream, 'reconfigure')(encoding='utf-8')
    try:
        sys.exit(main())
    except BrokenPipeError:
        sys.exit(0)
