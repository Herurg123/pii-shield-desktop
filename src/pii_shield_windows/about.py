"""Текст и только явно разрешённые ссылки раздела «О проекте»."""
from . import __version__

AUTHOR_URL = "https://rybalka.one/?utm_source=rybv_pii#pet-projects"
ABOUT_ICON_URL = "pii-shield:about-icon"

ABOUT_LINKS = frozenset({
    "https://rybalka.one/?utm_source=rybv_pii#pet-projects",
    "https://github.com/Herurg123/pii-shield-releases/releases",
    "https://github.com/kpshinnik/docs_masked",
    "https://github.com/Herurg123/pii-shield-core",
})
ABOUT_BODY_HTML = """
<p>Проект «Обезличиватель» создан с целью соблюдения цифровой гигиены при передаче чувствительных или приватных данных в Интернет, либо внешним нейросетям.</p>
<p>Алгоритм позволяет перед передачей наружу заменять обнаруженные персональные данные псевдонимами, сохраняя контекст документа. Получив ответ из нейросети, соответствующие обезличенные данные можно восстановить по локальному хранилищу. Полнота обнаружения не гарантируется: проверяйте результат и предупреждения перед передачей.</p>
<p>На каждом этапе у вас есть возможность проверить процесс обезличивания и восстановления. Приложение выводит подробные пояснения в процессе работы – внимательно читайте их.</p>
<p>Приложение работает полностью автономно, обработка документов не передаёт данные наружу, никаких внешних систем не требуется для работы приложения. Ссылки ниже открываются только по вашему нажатию в системном браузере.</p>
<p>Приложение поставляется «как есть» (as is) и используется вами на свой страх и риск.</p>
"""
ABOUT_FOOTER_HTML = """<p style="margin:0"><a href="https://rybalka.one/?utm_source=rybv_pii#pet-projects"><img src="pii-shield:about-icon" width="18" height="18" alt="Автор"></a> Автор: <a href="https://rybalka.one/?utm_source=rybv_pii#pet-projects">Рыбалка Виталий</a> |
<a href="https://github.com/Herurg123/pii-shield-releases/releases">Репозиторий проекта</a> |
В проекте используется разработка <a href="https://github.com/kpshinnik/docs_masked">docs_masked</a>, лицензия MIT +
<a href="https://github.com/Herurg123/pii-shield-core">собственные доработки</a> |
Версия приложения: """ + __version__ + """ от 06.12.2026</p>"""

# Совместимое полное представление для проверок ссылок.
ABOUT_HTML = ABOUT_BODY_HTML + ABOUT_FOOTER_HTML
