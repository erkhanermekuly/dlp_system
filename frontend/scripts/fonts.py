"""Writes the faces of the console into public/brand/fonts: Poppins for Latin, figures and signs, Montserrat for the
Cyrillic letters (Russian and Kazakh) that Poppins does not have (owner, 26.11.2026: «шрифты сделай Poppins»).

    python -m pip install --target <scratch>/pylib fonttools brotli
    PYTHONPATH=<scratch>/pylib python scripts/fonts.py <folder with the sources>

The sources are the files of the public repository google/fonts (both under the SIL Open Font License 1.1):
ofl/poppins/Poppins-{Regular,Medium,SemiBold,Bold}.ttf, ofl/poppins/OFL.txt, ofl/montserrat/Montserrat[wght].ttf,
ofl/montserrat/OFL.txt. Only the letters the console writes are kept, so the faces stay small; app.css names them
with unicode-range, so a page loads only the files whose letters it shows.
"""
import io
import shutil
import sys
from pathlib import Path

from fontTools import subset
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont

source = Path(sys.argv[1])
target = Path(__file__).resolve().parent.parent / 'public' / 'brand' / 'fonts'

# Latin with its accented letters, figures, and the signs of the text: dashes, quotes, the bullet, the ellipsis…
latin = set(range(0x20, 0x7F)) | set(range(0xA0, 0x100)) | set(range(0x2010, 0x2028)) | set(range(0x2030, 0x203B))
latin |= {0x0131, 0x0152, 0x0153, 0x0160, 0x0161, 0x0178, 0x017D, 0x017E, 0x2116, 0x20B8, 0x20AC, 0x2122, 0x2212, 0x2192, 0x2190}
# The Cyrillic block holds the Russian and the Kazakh letters (Ә Ғ Қ Ң Ө Ұ Ү Һ І).
cyrillic = set(range(0x400, 0x500))


def options():
    o = subset.Options()
    o.flavor = 'woff2'
    o.layout_features = ['kern', 'liga', 'calt', 'ccmp', 'locl', 'mark', 'mkmk', 'tnum', 'lnum']
    o.hinting = False
    o.desubroutinize = True
    o.name_IDs = [0, 1, 2, 3, 4, 5, 6]
    o.notdef_outline = True
    return o


def write(font, codes, name):
    have = set(font.getBestCmap())
    keep = sorted(codes & have)
    s = subset.Subsetter(options())
    s.populate(unicodes=keep)
    s.subset(font)
    font.flavor = 'woff2'
    font.save(target / name)
    return have


def ranges(codes):
    """unicode-range of app.css for a set of code points."""
    out, run = [], []
    for code in sorted(codes):
        if run and code == run[-1] + 1:
            run.append(code)
            continue
        if run:
            out.append(run)
        run = [code]
    if run:
        out.append(run)
    return ', '.join(f'U+{r[0]:04X}' if len(r) == 1 else f'U+{r[0]:04X}-{r[-1]:04X}' for r in out)


poppins = set()
for weight, style in [(400, 'Regular'), (500, 'Medium'), (600, 'SemiBold'), (700, 'Bold')]:
    poppins = write(TTFont(source / f'Poppins-{style}.ttf'), latin, f'poppins-{weight}.woff2') & latin

# Montserrat takes the Cyrillic letters and the signs Poppins lacks; its weights 400–700 stay one variable file.
montserrat = instantiateVariableFont(TTFont(source / 'Montserrat[wght].ttf'), {'wght': (400, 700)})
# The instanced font is saved and read again before subsetting: the subsetter trips over its lazy tables otherwise.
buffer = io.BytesIO()
montserrat.save(buffer)
buffer.seek(0)
montserrat = TTFont(buffer)
rest = cyrillic | (latin - poppins)
covered = write(montserrat, rest, 'montserrat-cyrillic.woff2') & rest

shutil.copyfile(source / 'OFL.txt', target / 'Poppins-OFL.txt')
shutil.copyfile(source / 'Montserrat-OFL.txt', target / 'Montserrat-OFL.txt')
for name in ['poppins-400.woff2', 'poppins-500.woff2', 'poppins-600.woff2', 'poppins-700.woff2', 'montserrat-cyrillic.woff2']:
    print(f'{name}: {(target / name).stat().st_size // 1024} KB')
print('Poppins unicode-range:', ranges(poppins))
print('Montserrat unicode-range:', ranges(covered))
