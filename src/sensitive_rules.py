# Additional sensitive-information rules: cloud keys, app secrets, personal data.
# Each entry is (name, regex, severity, description).  Capture group 1, when
# present, is the secret value inspected by the false-positive filters in
# apk_analysis.  Quotes are written as \x22 and \x27 to keep patterns readable.
from __future__ import annotations

from typing import List, Tuple

_Q = r'[\x22\x27]'
_VENDORS = (
    r'huawei|hwcloud|obs|baidu|bce|bos|qiniu|ucloud|jdcloud|volc\w*|kingsoft|ksyun|'
    r'upyun|netease|aliyun|alibaba|tencent|qcloud|cos|oss|s3|minio|azure|aws'
)
_SDK_VENDORS = (
    r'jpush|jiguang|umeng|getui|bugly|talkingdata|sensorsdata|growingio|sharesdk|'
    r'amap|baidumap|lbs|geetest|weibo|sina|qq|bmob|leancloud|agora|rongcloud|'
    r'yunxin|easemob|zego|trtc|xiaomi|oppo|vivo|meizu|hms|fcm'
)

EXTRA_RULES: List[Tuple[str, str, str, str]] = [
    # cloud access keys
    ('AWS 临时凭据 Key', r'\b(?:ASIA|ABIA|ACCA)[0-9A-Z]{16}\b', 'critical', 'AWS STS 临时 Access Key ID'),
    ('阿里云 STS Token', r'\bSTS\.[A-Za-z0-9]{30,}', 'high', '阿里云 STS 临时凭据'),
    ('火山引擎/金山云 AK', r'\bAKLT[A-Za-z0-9_-]{16,64}', 'critical', '火山引擎或金山云 Access Key'),
    (
        '云厂商 AK/SK 字段',
        r'(?i)(?:' + _VENDORS + r')[\w.-]{0,30}(?:access_?key|secret_?key|secret|(?<![A-Za-z])(?:ak|sk))[\w.-]{0,15}'
        + _Q + r'?\s*[:=,(]\s*' + _Q + r'([A-Za-z0-9/+=_-]{16,64})' + _Q,
        'high',
        '云厂商 AccessKey/SecretKey 字段赋值',
    ),
    ('GCP 服务账号文件', r'\x22type\x22\s*:\s*\x22service_account\x22', 'critical', 'Google Cloud 服务账号 JSON'),
    ('Azure SAS 签名', r'[?&]sv=\d{4}-\d{2}-\d{2}&[^\s\x22\x27]{0,300}?\bsig=[A-Za-z0-9%+/=]{30,}', 'high', 'Azure 共享访问签名 URL'),
    ('FCM 服务端密钥', r'\bAAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}', 'critical', 'Firebase Cloud Messaging 旧版服务端密钥'),
    ('DigitalOcean Token', r'\b(?:dop|doo|dor)_v1_[a-f0-9]{64}\b', 'high', 'DigitalOcean API Token'),
    ('HashiCorp Vault Token', r'\bhv[bsr]\.[A-Za-z0-9_-]{24,}(?![A-Za-z0-9_-])', 'high', 'HashiCorp Vault Token'),
    ('Google OAuth Client Secret', r'\bGOCSPX-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])', 'high', 'Google OAuth 客户端密钥'),
    ('HuggingFace Token', r'\bhf_[A-Za-z0-9]{30,}\b', 'high', 'HuggingFace 访问令牌'),
    ('Sentry Auth Token', r'\bsntry[su]_[A-Za-z0-9_=-]{40,}(?![A-Za-z0-9_=-])', 'high', 'Sentry 认证令牌'),
    ('OpenAI/Anthropic Key', r'\bsk-(?:ant-[A-Za-z0-9_-]{30,}|proj-[A-Za-z0-9_-]{30,}|[A-Za-z0-9]{32,})', 'critical', 'OpenAI 或 Anthropic API Key'),
    ('GitLab Token', r'\bglpat-[A-Za-z0-9_-]{20,}', 'high', 'GitLab Personal Access Token'),
    ('npm Token', r'\bnpm_[A-Za-z0-9]{36}\b', 'high', 'npm 访问令牌'),
    ('Twilio Key', r'\b(?:AC|SK)[0-9a-f]{32}\b', 'high', 'Twilio Account SID / API Key SID'),
    ('Sentry DSN', r'https://[0-9a-f]{32}(?::[0-9a-f]{32})?@[A-Za-z0-9.-]+/\d+', 'medium', 'Sentry DSN（含上报密钥）'),
    ('Slack Webhook', r'https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}', 'high', 'Slack Incoming Webhook'),
    ('飞书/Lark Webhook', r'https://open\.(?:feishu|larksuite)\.(?:cn|com)/open-apis/bot/v2/hook/[0-9a-f-]{36}', 'high', '飞书/Lark 群机器人 Webhook'),
    ('Discord Webhook', r'https://discord(?:app)?\.com/api/webhooks/\d{17,20}/[A-Za-z0-9_-]{60,}', 'high', 'Discord Webhook'),
    (
        '云存储桶地址',
        r'(?i)\b[a-z0-9][a-z0-9-]{2,62}\.(?:oss-[a-z0-9-]+\.aliyuncs\.com|cos\.[a-z0-9-]+\.myqcloud\.com'
        r'|obs\.[a-z0-9-]+\.myhuaweicloud\.com|s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com|bcebos\.com)\b',
        'low',
        '对象存储桶地址，需确认是否公开读写',
    ),
    # app credentials
    (
        'AppSecret(32位hex)',
        r'(?i)app_?secret\w{0,10}' + _Q + r'?\s*[:=,(]\s*' + _Q + r'?([0-9a-f]{32})(?![0-9a-f])',
        'high',
        '32 位十六进制 AppSecret',
    ),
    ('微信 AppID', r'\bwx[0-9a-f]{16}\b', 'low', '微信开放平台 AppID'),
    (
        '支付宝 AppID',
        r'(?i)alipay\w{0,20}app_?id\w{0,5}' + _Q + r'?\s*[:=,(]\s*' + _Q + r'?(20\d{14})(?!\d)',
        'low',
        '支付宝开放平台 AppID',
    ),
    ('Base64 PKCS8 私钥', r'MII[A-Za-z0-9+/]{1,6}ADANBgkqhkiG9w0BAQEFAASC[A-Za-z0-9+/=]{100,}', 'critical', 'Base64 编码的 PKCS8 RSA 私钥'),
    ('Base64 PKCS1 私钥', r'MII[A-Za-z0-9+/]{2,4}IBAAKC[A-Za-z0-9+/=]{100,}', 'critical', 'Base64 编码的 PKCS1 RSA 私钥'),
    (
        'SDK 凭据字段',
        r'(?i)\b(?:' + _SDK_VENDORS + r')[\w.-]{0,20}(?:app_?key|app_?secret|master_?secret|api_?key|client_?secret|secret|token)[\w.-]{0,10}'
        + _Q + r'?\s*[:=,(]\s*' + _Q + r'([A-Za-z0-9_-]{8,64})' + _Q,
        'medium',
        '第三方 SDK 的 AppKey/AppSecret/Token 赋值',
    ),
    (
        'Manifest meta-data 密钥',
        r'(?i)android:name=\x22[^\x22]{0,80}(?:api_?key|app_?key|app_?id|secret|token|access_?key|client_?id)[^\x22]{0,40}\x22'
        r'\s+android:value=\x22([^\x22@?][^\x22]{7,100})\x22',
        'medium',
        'AndroidManifest meta-data 中的密钥或 ID',
    ),
    ('腾讯地图 Key', r'(?<![A-Za-z0-9-])[A-Z0-9]{5}(?:-[A-Z0-9]{5}){5}(?![A-Za-z0-9-])', 'medium', '腾讯地图 SDK/WebService Key'),
    # personal data
    (
        '邮箱地址',
        r'(?i)(?<![A-Za-z0-9._%+-])[A-Za-z0-9][A-Za-z0-9._%+-]{1,63}@(?:[A-Za-z0-9-]{1,63}\.)+'
        r'(?:com|cn|net|org|io|co|me|edu|gov|info|top|xyz|tech|cc|tv|app|dev)\b',
        'low',
        '硬编码邮箱地址',
    ),
    (
        '银行卡号',
        r'(?<![0-9A-Za-z])(?:62\d{14,17}|4\d{12}(?:\d{3}){0,2}|5[1-5]\d{14}'
        r'|2(?:2(?:2[1-9]|[3-9]\d)|[3-6]\d{2}|7(?:[01]\d|20))\d{12}'
        r'|3[47]\d{13}|35(?:2[89]|[3-8]\d)\d{12,15}'
        r'|(?:6011|64[4-9]\d|65\d{2})\d{12,15})(?![0-9A-Za-z])',
        'medium',
        '银行卡号（通过 Luhn 校验）',
    ),
    (
        '护照号',
        r'(?i)(?:passport|护照号?)\w{0,10}' + _Q + r'?\s*[:=：]\s*' + _Q + r'?([EGPSDH]\d{8}|E[A-Z]\d{7})(?![0-9A-Za-z])',
        'medium',
        '护照号码',
    ),
    ('IMEI', r'(?i)\bimei\w{0,8}' + _Q + r'?\s*[:=,(]\s*' + _Q + r'?(\d{15})(?!\d)', 'medium', '硬编码设备 IMEI'),
    ('MAC 地址', r'(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:])', 'low', '硬编码 MAC 地址'),
]
