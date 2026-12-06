"""Удаление обычных внешних гиперссылок из локальной выдачи маски DOCX.

Не является полным аудитом полей, вложений, комментариев и иных частей.
Изменяется только временная выходная копия, не исходник и не Vault.
"""
from pathlib import Path
from zipfile import ZipFile
from xml.etree import ElementTree
from docx import Document
from docx.opc.constants import RELATIONSHIP_TYPE as RT
from docx.oxml.ns import qn
from .engine import EngineIssue, load_document

_R = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}"


def strip_external_docx_hyperlinks(path):
    path = Path(path)
    doc = Document(path)
    count = 0
    for part in doc.part.package.parts:
        external = {rid for rid, rel in part.rels.items()
                    if rel.is_external and rel.reltype == RT.HYPERLINK}
        if not external:
            continue
        root = getattr(part,"element",None)
        if root is None:
            raise EngineIssue("DOCX: внешняя ссылка находится в неподдерживаемой части.")
        for link in list(root.iter(qn("w:hyperlink"))):
            if link.get(qn("r:id")) not in external:
                continue
            parent = link.getparent()
            if parent is None:
                raise EngineIssue("DOCX: не удалось удалить внешнюю ссылку.")
            index = parent.index(link)
            for child in list(link):
                parent.insert(index,child)
                index += 1
            parent.remove(link)
        if any(value in external for node in root.iter()
               for key,value in node.attrib.items() if key.startswith(_R)):
            raise EngineIssue("DOCX: внешняя ссылка связана с неподдерживаемым объектом.")
        for rid in external:
            del part.rels[rid]
            count += 1
    # Проверяем не только доступные python-docx части, но и фактические
    # отношения в ZIP, включая оставшиеся недоступные части.
    def check(file):
        with ZipFile(file) as package:
            for name in package.namelist():
                if name.endswith(".rels"):
                    for rel in ElementTree.fromstring(package.read(name)):
                        if rel.get("Type")==RT.HYPERLINK and rel.get("TargetMode")=="External":
                            raise EngineIssue("DOCX: внешняя гиперссылка осталась в контейнере.")
    if not count:
        check(path)
        return 0
    before=load_document(path,answer=True)["units"]
    temporary=path.with_name(path.stem+".links-cleaned.docx")
    try:
        if temporary.exists():
            raise EngineIssue("DOCX: временный файл уже существует.")
        doc.save(temporary)
        check(temporary)
        if load_document(temporary,answer=True)["units"]!=before:
            raise EngineIssue("DOCX: очистка ссылки изменила текст.")
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)
    return count
