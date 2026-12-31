"""Evidence-based SOC report generation. No network requests."""
from datetime import datetime, timezone, timedelta
from io import BytesIO
from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Table, TableStyle

PHT = timezone(timedelta(hours=8), 'PHT')
def now_pht():
    return datetime.now(PHT).strftime('%Y-%m-%d %H:%M:%S PHT')

NAVY = colors.HexColor('#142C42')
TEAL = colors.HexColor('#007F85')
MUTED = colors.HexColor('#52677A')
LIGHT = colors.HexColor('#EDF3F6')

def assessment(item):
    vt = item.get('vt') or {}
    ab = item.get('abuse') or {}
    otx = item.get('otx') or {}
    if vt.get('status') == 'ok' and isinstance(vt.get('Malicious'), int) and vt['Malicious'] > 0:
        return 'Flagged by reputation source - investigate', 'A VirusTotal vendor flagged this indicator. Correlate with internal evidence before deciding containment.'
    if (vt.get('status') == 'ok' and isinstance(vt.get('Suspicious'), int) and vt['Suspicious'] > 0) or (isinstance(ab.get('Score'), int) and ab['Score'] > 0) or (not otx.get('error') and isinstance(otx.get('pulse_count'), int) and otx['pulse_count'] > 0):
        return 'Reputation context warrants review', 'At least one source reported suspicious or historical context. Verify relevance, age and observed activity.'
    if vt.get('status') == 'ok' and vt.get('Malicious') == 0 and vt.get('Suspicious') == 0:
        return 'No flags in returned results - unverified', 'No malicious or suspicious VirusTotal detections were returned. This does not establish that the indicator is safe.'
    return 'Inconclusive - insufficient evidence', 'Available results are incomplete, unavailable or unverified. No compromise verdict can be established.'

def generate_pdf(report_data, evtx_df=None, meta=None):
    meta = meta or {}
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, leftMargin=39, rightMargin=39, topMargin=53, bottomMargin=43, title='SOC Investigation Report', author='SOC Workbench')
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name='BodySOC', fontName='Helvetica', fontSize=9.2, leading=12, textColor=NAVY, spaceAfter=4, splitLongWords=1))
    styles.add(ParagraphStyle(name='HeadingSOC', fontName='Helvetica-Bold', fontSize=13, leading=17, textColor=TEAL, spaceBefore=9, spaceAfter=5, keepWithNext=True))
    styles.add(ParagraphStyle(name='TitleSOC', fontName='Helvetica-Bold', fontSize=23, leading=28, textColor=NAVY, spaceAfter=8))
    styles.add(ParagraphStyle(name='SmallSOC', fontName='Helvetica', fontSize=8, leading=11, textColor=MUTED, spaceAfter=5))
    styles.add(ParagraphStyle(name='WhiteSOC', fontName='Helvetica-Bold', fontSize=9, leading=12, textColor=colors.white))
    def p(value, style='BodySOC'):
        # Built-in fonts have limited Unicode coverage; preserve readable ASCII where possible.
        value = str(value if value is not None else 'Not available').replace('\x00','')
        return Paragraph(escape(value).replace('\n','<br/>'), styles[style])
    story=[]
    def add(v, style='BodySOC'): story.append(p(v,style))
    def heading(v): add(v,'HeadingSOC')
    def table(rows, headers=('Field','Result'), widths=(151,366)):
        data=[[p(h,'WhiteSOC') for h in headers]]+[[p(v) for v in r] for r in rows]
        t=Table(data,colWidths=widths,repeatRows=1, hAlign='LEFT')
        t.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),NAVY),('ROWBACKGROUNDS',(0,1),(-1,-1),[LIGHT,colors.white]),('VALIGN',(0,0),(-1,-1),'TOP'),('TOPPADDING',(0,0),(-1,-1),3),('BOTTOMPADDING',(0,0),(-1,-1),3),('LINEBELOW',(0,-1),(-1,-1),0.4,colors.HexColor('#CEDAE1'))]))
        story.append(t)
    def footer(c,d):
        w,h=A4
        c.setFillColor(NAVY); c.rect(0,h-39,w,39,fill=1,stroke=0)
        c.setFillColor(colors.white); c.setFont('Helvetica-Bold',10); c.drawString(39,h-25,'CSIRT  /  INVESTIGATION WORKBENCH')
        c.setFont('Helvetica',8); c.drawRightString(w-39,h-25,'ANALYST REVIEW REQUIRED')
        c.setStrokeColor(colors.HexColor('#CEDAE1')); c.line(39,34,w-39,34)
        c.setFillColor(MUTED); c.setFont('Helvetica',8); c.drawString(39,22,'Internal handling recommended  |  Evidence-based triage')
        c.drawRightString(w-39,22,f'Page {d.page}')
    items=list({(i.get('Type'),i.get('Indicator')):i for i in report_data.get('single_iocs',[])}.values())
    bulk=report_data.get('bulk_summary')
    has_evtx=evtx_df is not None and not evtx_df.empty
    add('Threat intelligence & investigation report','TitleSOC')
    add(meta.get('label','SOC triage  /  Automated evidence summary'),'SmallSOC')
    table([('Case / ticket',meta.get('case') or 'Not assigned'),('Analyst',meta.get('analyst') or 'Not specified'),('Generated',meta.get('generated') or now_pht())])
    heading('01  Executive assessment')
    add(f'Scope: {len(items)} unique direct indicator(s)' + (f'; {bulk.get("total_scanned",0)} bulk entries attempted' if bulk else '') + (f'; {len(evtx_df)} uploaded event records' if has_evtx else '') + '.')
    add('Reputation findings alone do not confirm an incident. Incident priority and business impact require internal evidence and analyst validation.')
    if not (items or bulk or has_evtx):
        if '[WAF]' in meta.get('context','') or '[WAF training example]' in meta.get('context',''):
            add('WAF findings appear in analyst context. Validate them with the original request and application logs.')
        else:
            add('No direct IOC, bulk scan or Windows event data has been loaded.')
    if meta.get('context'): add('Analyst context: '+meta['context'])
    if items:
        heading('02  Indicator findings')
        for item in items:
            vt=item.get('vt') or {}; ab=item.get('abuse') or {}; otx=item.get('otx') or {}; net=item.get('network') or {}
            verdict,reason=assessment(item)
            add(f'{item.get("Type","IOC")}  |  {item.get("Indicator","Unknown")}','HeadingSOC')
            add(verdict+'\n'+reason)
            rows=[('Lookup time',item.get('Timestamp','Not recorded')),('VirusTotal status',vt.get('status','Not recorded')),('Malicious / suspicious',f'{vt.get("Malicious","Not recorded")} / {vt.get("Suspicious","Not recorded")}'),('Harmless / undetected',f'{vt.get("harmless","Not recorded")} / {vt.get("undetected","Not recorded")}')]
            if item.get('Type')=='IP':
                rows.extend([('ISP / ASN / country',f'{ab.get("ISP") or net.get("owner") or "Not recorded"} / {net.get("asn") or "Not recorded"} / {ab.get("country") or net.get("country") or "Not recorded"}'),('Reverse DNS',net.get('ptr') or 'Not recorded'),('Usage type',ab.get('usage') or 'Not recorded'),('AbuseIPDB',f'{ab.get("Score","Not queried / recorded")}'+(' / 100' if isinstance(ab.get('Score'),int) else '')+f'; reports (90 days): {ab.get("reports","Not recorded")}')])
            rows.append(('AlienVault OTX',('Lookup failed' if otx.get('error') else str(otx.get('pulse_count','Not queried / recorded'))+' pulse(s)' if 'pulse_count' in otx else 'Not queried / recorded')))
            table(rows)
            if vt.get('Detections'):
                add('Flagging vendors','HeadingSOC')
                table([(v.get('Security Vendor','Unknown'),str(v.get('Verdict',''))+' / '+str(v.get('Detection',''))) for v in vt['Detections']],('Vendor','Finding'))
            if otx.get('pulses'):
                add('OTX pulse names (up to 5): '+ '; '.join(str(v.get('name','Unnamed')) for v in otx['pulses'][:5]))
            add('Sources: VirusTotal; AbuseIPDB and AlienVault OTX if queried. Results reflect lookup-time data, not a live verdict.','SmallSOC')
    if bulk:
        heading('Bulk IOC assessment')
        table([('Entries attempted',bulk.get('total_scanned','Not recorded')),('Entries with malicious vendor flags',bulk.get('malicious_found','Not recorded'))])
        add('Attempted entries may include failed or rate-limited lookups; consult the exported CSV for individual status.')
    if has_evtx:
        heading('Uploaded endpoint logs')
        add(f'{len(evtx_df)} event records parsed. Event IDs and ATT&CK hints are not proof of malicious behavior.')
        if 'Event ID' in evtx_df.columns:
            table([(str(k),str(v)) for k,v in evtx_df['Event ID'].value_counts().items()],('Event ID','Record count'))
    heading('Recommended next steps')
    if items or bulk:
        add('1. Correlate indicators with approved SIEM, firewall, proxy, DNS and EDR logs as applicable. Record timestamps, affected assets, traffic direction and action taken.')
        add('2. Validate business ownership and activity context. For an IP, determine whether connections were allowed or blocked, and whether a session or data transfer occurred.')
        add('3. Escalate or request containment only if internal evidence and business impact support it, following approval and change-control procedures.')
    if has_evtx: add('Review event providers, parent processes, accounts and related timelines; preserve original evidence before any remediation.')
    add('Disposition: Analyst validation pending. No automatic blocking, isolation or credential rotation is authorized by this report.','SmallSOC')
    doc.build(story,onFirstPage=footer,onLaterPages=footer)
    return buffer.getvalue()
