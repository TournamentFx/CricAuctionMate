"""CricAuctionMate backend: Flask + PostgreSQL.

Stores generic JSON documents at slash paths (leagues/<id>, leagues/<id>/players/<pid>),
so the front-end data model stays flexible. Writes need a signed-in user who owns the league.
Read-only viewers use the share key: /?k=<SHARE_KEY>.
"""
import csv, hmac, json, os, re, secrets, time
from flask import Flask, jsonify, request, session, send_from_directory, send_file, abort
from werkzeug.security import generate_password_hash, check_password_hash
import psycopg
from psycopg.rows import dict_row
from psycopg.errors import UniqueViolation
from openpyxl import load_workbook

BASE = os.path.dirname(os.path.abspath(__file__))
DATABASE_URL = os.environ.get('DATABASE_URL', '')  # postgresql://user:pass@host/db?sslmode=require
SHARE_KEY = os.environ.get('SHARE_KEY', '')

app = Flask(__name__, static_folder=os.path.join(BASE, 'static'), static_url_path='')
app.secret_key = os.environ.get('SECRET_KEY') or secrets.token_hex(32)
app.config['MAX_CONTENT_LENGTH'] = 8 * 1024 * 1024  # photos are base64 inside JSON
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_SECURE'] = os.environ.get('COOKIE_SECURE') == '1'  # 1 on the live HTTPS site


def run(sql, args=(), one=False, fetch=False):
    """Run one SQL statement. Write ? placeholders; they are converted to Postgres %s."""
    if not DATABASE_URL:
        raise RuntimeError('DATABASE_URL is not set')
    sql = sql.replace('?', '%s')
    with psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True) as c:
        cur = c.execute(sql, args)
        if fetch:
            return cur.fetchone() if one else cur.fetchall()
        return None


def init_db():
    """Create tables once. The advisory lock stops two gunicorn workers from creating them at the same time."""
    if not DATABASE_URL:
        raise SystemExit(
            '\n\nDATABASE_URL is not set.\n'
            'Set it to your Neon connection string before starting the app, for example:\n'
            '  export DATABASE_URL="postgresql://USER:PASSWORD@HOST/DBNAME?sslmode=require"\n'
        )
    with psycopg.connect(DATABASE_URL) as c:
        c.execute('SELECT pg_advisory_xact_lock(424242)')
        c.execute('CREATE TABLE IF NOT EXISTS users(id SERIAL PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT, pw TEXT NOT NULL)')
        c.execute('CREATE TABLE IF NOT EXISTS docs(path TEXT PRIMARY KEY, data TEXT NOT NULL, updated DOUBLE PRECISION)')


init_db()


def err(msg, code=400):
    return jsonify(error=msg), code


def key_ok():
    k = request.args.get('k', '')
    return bool(SHARE_KEY) and hmac.compare_digest(k, SHARE_KEY)


def can_read():
    return bool(session.get('uid')) or key_ok()


def valid_path(path):
    segs = path.split('/')
    if len(segs) % 2 or len(segs) > 8:  # documents have even segment counts
        return None
    if any(not re.fullmatch(r'[A-Za-z0-9_-]{1,80}', s) for s in segs):
        return None
    return segs


def owner_of(league_id):
    row = run('SELECT data FROM docs WHERE path=?', ('leagues/' + league_id,), one=True, fetch=True)
    return json.loads(row['data']).get('owner') if row else None


def check_owner(segs):
    """Only the league's owner may write anything under leagues/<id>."""
    if segs[0] == 'leagues' and len(segs) >= 2:
        own = owner_of(segs[1])
        if own is not None and own != session.get('uid'):
            abort(403, description='This league belongs to another organiser')


@app.route('/')
def index():
    return send_from_directory(app.static_folder, 'index.html')


@app.post('/api/signup')
def signup():
    b = request.get_json(force=True) or {}
    email = (b.get('email') or '').strip().lower()
    pw = b.get('password') or ''
    if not email or len(pw) < 8:
        return err('Email and a password of at least 8 characters are required')
    try:
        uid = run('INSERT INTO users(email,name,pw) VALUES(?,?,?) RETURNING id',
                  (email, (b.get('name') or '').strip(), generate_password_hash(pw, method='pbkdf2:sha256')),
                  one=True, fetch=True)['id']  # PBKDF2 works on every Python version
    except UniqueViolation:
        return err('That email is already registered', 409)
    session['uid'] = uid
    return jsonify(ok=True)


@app.post('/api/login')
def login():
    b = request.get_json(force=True) or {}
    u = run('SELECT id,pw FROM users WHERE email=?', ((b.get('email') or '').strip().lower(),), one=True, fetch=True)
    if not u or not check_password_hash(u['pw'], b.get('password') or ''):
        return err('Wrong email or password', 401)
    session['uid'] = u['id']
    return jsonify(ok=True)


@app.post('/api/logout')
def logout():
    session.clear()
    return jsonify(ok=True)


@app.get('/api/me')
def me():
    user = None
    if session.get('uid'):
        r = run('SELECT id,email,name FROM users WHERE id=?', (session['uid'],), one=True, fetch=True)
        user = dict(r) if r else None
        if not user:
            session.clear()
    return jsonify(user=user, canRead=bool(user) or key_ok())


@app.get('/api/col')
def get_col():
    if not can_read():
        return err('Sign in or use the share link', 401)
    path = request.args.get('path', '')
    segs = path.split('/') if path else []
    if not segs or len(segs) % 2 == 0 or any(not re.fullmatch(r'[A-Za-z0-9_-]{1,80}', s) for s in segs):
        return err('Bad collection path')  # collections have odd segment counts
    uid = session.get('uid')
    rows = run('SELECT path,data FROM docs WHERE substr(path,1,CAST(? AS INTEGER))=?', (len(path) + 1, path + '/'), fetch=True)  # exact prefix, no LIKE wildcards
    out = []
    for r in rows:
        rest = r['path'][len(path) + 1:]
        if '/' in rest:
            continue  # only direct children
        d = json.loads(r['data'])
        if path == 'leagues' and uid and d.get('owner') != uid:
            continue  # signed-in organisers see their own leagues only
        if path == 'leagues' and d.get('owner') != uid:
            d.pop('regToken', None)  # only the owner may see the secret links
            d.pop('viewToken', None)
        out.append({'id': rest, 'data': d})
    return jsonify(docs=out)


@app.put('/api/doc')
def put_doc():
    uid = session.get('uid')
    if not uid:
        return err('Sign in to make changes', 401)
    path = request.args.get('path', '')
    segs = valid_path(path)
    data = request.get_json(force=True)
    if not segs or not isinstance(data, dict):
        return err('Bad document path or body')
    check_owner(segs)
    if segs[0] == 'leagues' and len(segs) == 2:
        prev = run('SELECT data FROM docs WHERE path=?', (path,), one=True, fetch=True)
        prev = json.loads(prev['data']) if prev else {}
        data['owner'] = prev.get('owner') or uid  # the server sets ownership, never the browser
        data['regToken'] = prev.get('regToken') or secrets.token_urlsafe(16)  # secret link for self-registration
        data['viewToken'] = prev.get('viewToken') or secrets.token_urlsafe(16)  # public live-view link
    run('INSERT INTO docs(path,data,updated) VALUES(?,?,?) ON CONFLICT(path) DO UPDATE SET data=excluded.data, updated=excluded.updated',
        (path, json.dumps(data), time.time()))
    return jsonify(ok=True)


@app.delete('/api/doc')
def delete_doc():
    if not session.get('uid'):
        return err('Sign in to make changes', 401)
    path = request.args.get('path', '')
    segs = valid_path(path)
    if not segs:
        return err('Bad document path')
    check_owner(segs)
    run('DELETE FROM docs WHERE path=?', (path,))
    return jsonify(ok=True)


def find_league(field, token):
    """Find a league whose secret field (regToken or viewToken) matches. Scans league documents only."""
    for r in run("SELECT path,data FROM docs WHERE substr(path,1,8)='leagues/'", fetch=True):
        lid = r['path'][8:]
        if '/' in lid:
            continue
        d = json.loads(r['data'])
        if d.get(field) and hmac.compare_digest(d[field], token):
            return lid, d
    return None, None


def league_by_token(token):
    return find_league('regToken', token)


@app.get('/robots.txt')
def robots_txt():
    base = request.host_url.rstrip('/')
    body = ('User-agent: *\n'
            'Allow: /\n'
            'Disallow: /api/\n'
            'Disallow: /v/\n'
            'Disallow: /r/\n'
            'Disallow: /live/\n'
            '\n'
            'Sitemap: %s/sitemap.xml\n') % base
    return body, 200, {'Content-Type': 'text/plain'}


@app.get('/sitemap.xml')
def sitemap_xml():
    base = request.host_url.rstrip('/')
    body = ('<?xml version="1.0" encoding="UTF-8"?>\n'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
            '  <url><loc>%s/</loc><changefreq>monthly</changefreq><priority>1.0</priority></url>\n'
            '</urlset>\n') % base
    return body, 200, {'Content-Type': 'application/xml'}


@app.get('/healthz')
def healthz():
    """Tiny page for uptime monitors (e.g. UptimeRobot) to ping and keep the free service awake."""
    return 'ok', 200, {'Content-Type': 'text/plain'}


@app.get('/live/<lid>')
def live_page(lid):
    return send_from_directory(app.static_folder, 'live.html')


@app.get('/v/<token>')
def public_view_page(token):
    return send_from_directory(app.static_folder, 'live.html')


@app.get('/api/public/<token>')
def public_league(token):
    lid, d = find_league('viewToken', token)
    if not d:
        return err('This auction link is not valid', 404)
    league = {k: d.get(k) for k in ['name', 'logo', 'budget', 'min', 'minSquad', 'maxSquad', 'size',
                                    'steps', 'teams', 'cur', 'sale', 'form']}
    prefix = 'leagues/%s/players/' % lid
    rows = run('SELECT data FROM docs WHERE substr(path,1,CAST(? AS INTEGER))=?', (len(prefix), prefix), fetch=True)
    players = [{k: p.get(k) for k in ['id', 'data', 'photo', 'status', 'team', 'price', 'seq', 'name', 'nameKey']}
               for p in (json.loads(r['data']) for r in rows)]
    for p in players:
        if p['id'] != d.get('cur'):
            # public viewers see names only; details and photos are sent only for the player on the block
            p['data'] = {p.get('nameKey') or 'Name': p.get('name') or ''}
            p['photo'] = ''  # prices of sold players stay visible (for squads and results)
    return jsonify(league=league, players=players)


@app.get('/r/<token>')
def register_page(token):
    return send_from_directory(app.static_folder, 'register.html')


@app.get('/api/reg/<token>')
def reg_info(token):
    lid, d = league_by_token(token)
    if not d:
        return err('Registration link not found', 404)
    return jsonify(name=d.get('name'), open=bool(d.get('regOpen')), form=d.get('form', []), logo=d.get('logo', ''))


@app.post('/api/reg/<token>')
def reg_submit(token):
    lid, d = league_by_token(token)
    if not d:
        return err('Registration link not found', 404)
    if not d.get('regOpen'):
        return err('Registration is closed', 403)
    vals = (request.get_json(force=True) or {}).get('data') or {}
    data, photo = {}, ''
    for x in d.get('form', []):
        v = vals.get(x['id'], '')
        if x['type'] == 'photo':
            if v and (not str(v).startswith('data:image/') or len(v) > 2_000_000):
                return err('Photo must be an image under about 1.5 MB')
            if x.get('req') and not v:
                return err(x['label'] + ' is required')
            photo = v
            continue
        v = str(v).strip()[:500]
        if x.get('req') and not v:
            return err(x['label'] + ' is required')
        if x['type'] == 'number' and v and not re.fullmatch(r'-?\d+(\.\d+)?', v):
            return err(x['label'] + ' must be a number')
        if x['type'] == 'select' and v and v not in (x.get('opts') or []):
            return err('Choose a valid ' + x['label'])
        data[x['label']] = v
    pid = secrets.token_urlsafe(8)
    tf = next((x for x in d.get('form', []) if x.get('title')), None) or next((x for x in d.get('form', []) if x['type'] == 'text'), None)
    player = {'id': pid, 'data': data, 'photo': photo, 'status': 'pending', 'team': None, 'price': 0,
              'seq': int(time.time() * 1000), 'name': data.get(tf['label'], '') if tf else '',
              'nameKey': tf['label'] if tf else None}
    run('INSERT INTO docs(path,data,updated) VALUES(?,?,?)', ('leagues/%s/players/%s' % (lid, pid), json.dumps(player), time.time()))
    return jsonify(ok=True)


# ---------- PDF squad reports (server-side, consistent in every browser) ----------
import io, base64, datetime
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.lib import colors
from reportlab.lib.utils import ImageReader
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Image, Spacer, PageBreak
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from xml.sax.saxutils import escape as xesc

FONT_DIR = os.path.join(BASE, 'fonts')
try:  # bundled DejaVu fonts cover Latin, accented and many symbol characters
    pdfmetrics.registerFont(TTFont('Body', os.path.join(FONT_DIR, 'DejaVuSans.ttf')))
    pdfmetrics.registerFont(TTFont('Body-Bold', os.path.join(FONT_DIR, 'DejaVuSans-Bold.ttf')))
    BODY, BOLD = 'Body', 'Body-Bold'
except Exception:
    BODY, BOLD = 'Helvetica', 'Helvetica-Bold'
BRAND = colors.HexColor('#9a3412')
GOLD = colors.HexColor('#f59e0b')


def _img(data_url, size):
    if not data_url or ',' not in str(data_url):
        return ''
    try:
        return Image(io.BytesIO(base64.b64decode(str(data_url).split(',', 1)[1])), width=size, height=size, kind='proportional')
    except Exception:
        return ''


def _raw(data_url):
    if not data_url or ',' not in str(data_url):
        return None
    try:
        return base64.b64decode(str(data_url).split(',', 1)[1])
    except Exception:
        return None


def _details(p):
    items = list(p.get('data', {}).items())
    k = p.get('nameKey')
    return items[1:] if k is None else [(a, b) for a, b in items if a != k]


def build_pdf(lg, players, team_id=None):
    teams = [t for t in lg.get('teams', []) if not team_id or t.get('id') == team_id]
    if team_id and not teams:
        raise ValueError('team not found')
    league = lg.get('name') or 'League'
    logo_raw = _raw(lg.get('logo'))
    gen = datetime.date.today().strftime('%d %b %Y')
    maxs = lg.get('maxSquad') or lg.get('size') or 0
    cell = ParagraphStyle('cell', fontName=BODY, fontSize=8.5, leading=11)
    head = ParagraphStyle('head', parent=cell, fontName=BOLD, textColor=colors.white)
    muted = ParagraphStyle('muted', parent=cell, textColor=colors.HexColor('#6b7280'))
    tname = ParagraphStyle('tname', fontName=BOLD, fontSize=15, leading=19, textColor=BRAND)
    story = []
    if not teams:
        story.append(Paragraph('No teams yet.', muted))
    for i, t in enumerate(teams):
        mine = [p for p in players if p.get('status') == 'sold' and p.get('team') == t['id']]
        spent = sum(p.get('price', 0) for p in mine)
        left = lg.get('budget', 0) - spent
        summary = '%d players (squad %s–%s) · spent %s · purse left %s' % (len(mine), lg.get('minSquad', 0), maxs, spent, left)
        hdr = Table([[_img(t.get('logo'), 20 * mm) or '', [Paragraph(xesc(t['name']), tname), Paragraph(summary, muted)]]],
                    colWidths=[24 * mm, 150 * mm])
        hdr.setStyle(TableStyle([('VALIGN', (0, 0), (-1, -1), 'MIDDLE'), ('LEFTPADDING', (0, 0), (-1, -1), 0)]))
        rows = [[Paragraph(h, head) for h in ['Photo', 'Name', 'Details', 'Price']]]
        for p in mine:
            det = ' · '.join('%s: %s' % (k, v) for k, v in _details(p) if v)
            rows.append([_img(p.get('photo'), 12 * mm) or '', Paragraph(xesc(p.get('name') or (p.get('data') or {}).get('Name') or next(iter((p.get('data') or {}).values()), '')), cell),
                         Paragraph(xesc(det), cell), Paragraph(str(p.get('price', 0)), cell)])
        if not mine:
            rows.append(['', Paragraph('No players yet', muted), '', ''])
        tbl = Table(rows, colWidths=[16 * mm, 50 * mm, 92 * mm, 16 * mm], repeatRows=1)
        tbl.setStyle(TableStyle([('BACKGROUND', (0, 0), (-1, 0), BRAND), ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
                                 ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f3f4f6')]),
                                 ('LINEBELOW', (0, 0), (-1, -1), 0.25, colors.HexColor('#e5e7eb'))]))
        story += [hdr, Spacer(1, 6 * mm), tbl]
        if i < len(teams) - 1:
            story.append(PageBreak())

    def page(c, d):
        w, h = A4
        c.saveState()
        c.setFillColor(BRAND)
        c.rect(0, h - 24 * mm, w, 24 * mm, fill=1, stroke=0)
        tx = 27 * mm
        if logo_raw:  # league logo, or the cricket-ball mark when there is none
            try:
                c.drawImage(ImageReader(io.BytesIO(logo_raw)), 17 * mm, h - 21 * mm, width=18 * mm, height=18 * mm,
                            preserveAspectRatio=True, mask='auto')
                tx = 39 * mm
            except Exception:
                pass
        else:
            c.setFillColor(GOLD)
            c.circle(21 * mm, h - 12 * mm, 2.6 * mm, fill=1, stroke=0)
        c.setFillColor(colors.white)
        c.setFont(BOLD, 15)
        c.drawString(tx, h - 12 * mm, league)
        c.setFont(BODY, 9)
        c.drawString(tx, h - 18 * mm, 'CricAuctionMate · Squad report' + (' · ' + teams[0]['name'] if team_id and teams else ''))
        c.drawRightString(w - 18 * mm, h - 12 * mm, gen)
        c.setStrokeColor(colors.HexColor('#e5e7eb'))
        c.line(18 * mm, 14 * mm, w - 18 * mm, 14 * mm)
        c.setFillColor(colors.HexColor('#6b7280'))
        c.setFont(BODY, 8)
        c.drawString(18 * mm, 9 * mm, 'Generated by CricAuctionMate')
        c.drawRightString(w - 18 * mm, 9 * mm, 'Page %d' % d.page)
        c.restoreState()

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=34 * mm,
                            bottomMargin=22 * mm, title=league + ' squads', author='CricAuctionMate')
    doc.build(story, onFirstPage=page, onLaterPages=page)
    buf.seek(0)
    return buf


@app.get('/api/export/<lid>/squads.pdf')
def export_squads(lid):
    if not can_read():
        return err('Sign in or use the share link', 401)
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,80}', lid):
        return err('Bad league id', 404)
    row = run('SELECT data FROM docs WHERE path=?', ('leagues/' + lid,), one=True, fetch=True)
    if not row:
        return err('League not found', 404)
    lg = json.loads(row['data'])
    prefix = 'leagues/%s/players/' % lid
    players = [json.loads(r['data']) for r in run('SELECT data FROM docs WHERE substr(path,1,CAST(? AS INTEGER))=?', (len(prefix), prefix), fetch=True)]
    try:
        buf = build_pdf(lg, players, request.args.get('team') or None)
    except ValueError:
        return err('Team not found', 404)
    fname = re.sub(r'[^\w\- ]', '', request.args.get('team') and next((t['name'] for t in lg.get('teams', []) if t.get('id') == request.args.get('team')), '') or lg.get('name', 'league')) or 'league'
    return send_file(buf, mimetype='application/pdf', as_attachment=True, download_name=fname + '-squads.pdf')


def _cell(v):
    if v is None:
        return ''
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    return str(v).strip()


@app.post('/api/import/parse')
def import_parse():
    """Read a CSV or Excel file and return its header row and rows for column mapping (in the browser)."""
    if not session.get('uid'):
        return err('Sign in to import players', 401)
    f = request.files.get('file')
    if not f:
        return err('Choose a CSV or Excel file')
    name = (f.filename or '').lower()
    raw = f.read()
    try:
        if name.endswith('.csv'):
            rows = list(csv.reader(io.StringIO(raw.decode('utf-8-sig', errors='replace'))))
        elif name.endswith(('.xlsx', '.xlsm')):
            wb = load_workbook(io.BytesIO(raw), read_only=True, data_only=True)
            rows = [[_cell(c) for c in r] for r in wb.worksheets[0].iter_rows(values_only=True)]
        else:
            return err('Use a .csv or .xlsx file (save old .xls files as .xlsx first)')
    except Exception:
        return err('Could not read that file. Check it is a valid CSV or XLSX.')
    rows = [[_cell(c) for c in r] for r in rows if any(str(c).strip() for c in r)]
    if len(rows) < 2:
        return err('The file needs a header row and at least one player row')
    headers = rows[0]
    body = rows[1:]
    return jsonify(headers=headers, rows=body[:1000], total=len(body))


@app.errorhandler(Exception)
def server_error(e):
    from werkzeug.exceptions import HTTPException
    if isinstance(e, HTTPException):
        return err(e.description or e.name, e.code or 500)
    app.logger.exception('Unhandled error')  # full traceback goes to the server terminal/log
    return err('Server error: ' + type(e).__name__ + ' (see server log)', 500)


@app.errorhandler(403)
def forbidden(e):
    return err(e.description or 'Forbidden', 403)


if __name__ == '__main__':
    app.run(debug=True, port=8000)
