import os
"""Local shared-control keyboard and native state regression (no backend)."""
import argparse,json
from pathlib import Path
from playwright.sync_api import sync_playwright
ap=argparse.ArgumentParser();ap.add_argument('--base',default='http://127.0.0.1:18835');ap.add_argument('--output',type=Path,required=True);a=ap.parse_args();rows=[]
with sync_playwright() as pw:
 b=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_EXECUTABLE'),args=['--no-sandbox']);p=b.new_page(viewport={'width':1440,'height':900});p.goto(a.base+'/ui-catalog.html');p.get_by_role('heading',name='Clavex component catalog').wait_for()
 assert p.get_by_label('Read only',exact=True).get_attribute('readonly') is not None
 assert p.get_by_label('Disabled',exact=True).is_disabled();assert p.get_by_role('button',name='Disabled',exact=True).is_disabled();rows.append({'case':'native-readonly-disabled','result':'PASS'})
 for name,role in [('Enabled','checkbox'),('Notifications','switch')]:
  el=p.get_by_role(role,name=name);el.focus();p.keyboard.press('Space');assert el.is_checked()
 rows.append({'case':'checkbox-switch-keyboard','result':'PASS'})
 tabs=p.get_by_role('tab');tabs.first.focus();p.keyboard.press('ArrowRight');assert tabs.nth(1).get_attribute('aria-selected')=='true';rows.append({'case':'tabs-keyboard','result':'PASS'})
 action=p.get_by_role('button',name='Open dialog');action.click();dialog=p.get_by_role('dialog');dialog.wait_for();p.wait_for_timeout(100)
 for i in range(20):
  p.keyboard.press('Tab');assert dialog.evaluate('e=>e.contains(document.activeElement)')
 p.keyboard.press('Escape');assert dialog.count()==0;assert action.evaluate('e=>e===document.activeElement');rows.append({'case':'dialog-trap-escape-restore','result':'PASS'})
 p.screenshot(path=str(a.output.with_suffix('.png')),full_page=True);b.close()
a.output.write_text(json.dumps(rows,indent=2)+'\n')
