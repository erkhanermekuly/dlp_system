"""Short-lived parser process. Input <= 1 MiB, bounded OOXML expansion, 10s parent timeout."""

import base64
import io
import json
import sys
import zipfile
import xml.etree.ElementTree as ET


def extract(name, data):
    extension = name.lower().rsplit(".", 1)[-1]
    if extension in ("txt", "csv", "log"):
        try:
            return data.decode("utf-8-sig")[:100000]
        except UnicodeDecodeError:
            raise ValueError("Кодировка не UTF-8")
    if extension == "pdf":
        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(data))
        if reader.is_encrypted:
            raise ValueError("Зашифрованный документ")
        if len(reader.pages) > 100:
            raise ValueError("Лимит 100 страниц")
        return "\n".join((p.extract_text() or "")[:100000] for p in reader.pages)[:100000]
    if extension in ("docx", "xlsx", "pptx"):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            entries = z.infolist()
            if len(entries) > 2000 or sum(i.file_size for i in entries) > 8 * 1024 * 1024:
                raise ValueError("Превышен лимит распаковки")
            if any(i.flag_bits & 1 for i in entries):
                raise ValueError("Зашифрованный документ")
            texts = []
            for item in entries:
                if item.filename.startswith(("word/", "xl/", "ppt/slides/")) and item.filename.endswith(".xml"):
                    blob = z.read(item)
                    if b"<!DOCTYPE" in blob or b"<!ENTITY" in blob:
                        raise ValueError("DTD запрещён")
                    texts.append(" ".join(ET.fromstring(blob).itertext()))
            return "\n".join(texts)[:100000]
    raise ValueError("Неподдерживаемый формат")


if __name__ == "__main__":
    try:
        # POSIX deployment: strict per-parser CPU/address-space limits.
        if sys.platform != "win32":
            import resource

            resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024, 256 * 1024 * 1024))
            resource.setrlimit(resource.RLIMIT_CPU, (5, 5))
        req = json.load(sys.stdin)
        text = extract(req["filename"], base64.b64decode(req["data"]))
        if not text.strip():
            raise ValueError("Нет извлекаемого текста; требуется OCR или другой парсер")
        result = {"status": "inspected", "text": text}
    except Exception as e:
        result = {"status": "not_inspected", "reason": str(e)[:200]}
    print(json.dumps(result, ensure_ascii=True))
