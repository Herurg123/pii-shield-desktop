"""Классификация идентификаторов локальных адаптеров.

Сопоставление точных прежних значений по SHA-256 не является аутентификацией.
Никакая нормализация, автоматическая миграция Vault или повторный scan здесь
не выполняется. Семейства прежних версий остаются только для чтения.
"""
import hashlib

CURRENT = "pii-shield-core-0.1.0rc6-v1"
_PREVIOUS_RC5 = "pii-shield-core-0.1.0rc5-v1"
_PREVIEW_G = "pii-shield-core-stage29g-v1"
CURRENT_SCOPED = CURRENT + "-scope-v1"
PUBLIC_LEGACY = "public-docs-masked-v1-probe"
# SHA-256 полного UTF-8 значения сохранённого adapter, не SHA коммитов.
_HISTORICAL = {
    "33a82ead0f2a97dbfa5bb45783d77c8b891153fb024a9fee684050b46c79aa73": ('legacy-stage22', False, False),
    "481a5c030117ef5fc1fc43a5e23b4577b43c43d93f3df90297831ab0805771f6": ('legacy-stage23', False, False),
    "13673391d5b032db9fc57dc55457e93b40e14db00bbe5938394d837c83ac2257": ('legacy-stage23-scope-v1', True, False),
    "fff8d88d234ef2db7501acca5486cc67d9710da503544a667501a070c7087f28": ('legacy-stage27', False, False),
    "ed92b5ae912425b299000aa2e113add48f9a6082cdb32b32167471880bb0c992": ('legacy-stage27-scope-v1', True, False),
    "b3fcd0e781a25d05cf809ebf27608f3ec8346f99887b6f342d7422da819d11b4": ('legacy-stage24-27', False, False),
    "4bbe01f64a9c96424b1f114e7abd0b5afa5f921e88c3ed044d107c3388e13630": ('legacy-stage24-27-scope-v1', True, False),
    "ee7f100d3f91bb4d93dd5dd78eea08484c7ed124b6bfe9f9e075d9a3ec31b161": ('legacy-stage29', False, False),
    "51c4d98ba6d9d78b94081f4c7dc48bd0c44c3ea90ca107581bf56e0a5fb4aec3": ('legacy-stage29-scope-v1', True, False),
    "9b5f1181dc0036168bdb15669fd7aa0eb1c31232d98f6845efccf677515ed5be": ('legacy-stage29b', False, False),
    "7c72e30f221a5d2dbde5f321e669826acd95dc26e044d750865766e94320cf24": ('legacy-stage29b-scope-v1', True, False),
    "8175d1fd3e34e095edbef09d719325e856991996388e72ef8a31f973a46dfe37": ('legacy-stage29c', False, False),
    "39b87477aeddd531e22e97651dac8ed54afd5a15c5b239deeb47f966d645e603": ('legacy-stage29c-scope-v1', True, False),
    "fa874109ae58eee6e9875d901e308f0aec58175cd20c96cc3f0dae57586f9c33": ('legacy-stage29e', False, True),
    "084c240f7a571242201047c0a71e98c0bb92cef0e3909914ec6ff76223264845": ('legacy-stage29e-scope-v1', True, True),
    "22e19ec7484b29af78a9b070948cd619da45ee5856ce518177eac37b39426528": ('legacy-stage29g', False, True),
    "a2e640768477adf4ab0e8cea820b8754baa0aaf994e2f151aff38c470fb7079d": ('legacy-stage29g-scope-v1', True, True),
}


def classify(value):
    """(семейство, scoped, строгая ручная проверка, текущий адаптер) или None."""
    if type(value) is not str or not value or len(value) > 160:
        return None
    if value == CURRENT:
        return CURRENT, False, True, True
    if value == CURRENT_SCOPED:
        return CURRENT_SCOPED, True, True, True
    if value == _PREVIOUS_RC5:
        return "legacy-rc5", False, True, False
    if value == _PREVIOUS_RC5 + "-scope-v1":
        return "legacy-rc5-scope-v1", True, True, False
    if value == _PREVIEW_G:
        return "legacy-preview-g", False, True, False
    if value == _PREVIEW_G + "-scope-v1":
        return "legacy-preview-g-scope-v1", True, True, False
    if value == PUBLIC_LEGACY:
        return PUBLIC_LEGACY, False, False, False
    try:
        old = _HISTORICAL.get(hashlib.sha256(value.encode("utf-8")).hexdigest())
    except UnicodeError:
        return None
    return (*old, False) if old is not None else None


def is_readable(value):
    return classify(value) is not None


def is_scoped(value):
    result = classify(value)
    return result is not None and result[1]


def is_strict_manual(value):
    result = classify(value)
    return result is not None and result[2]


def is_current(value):
    result = classify(value)
    return result is not None and result[3]
