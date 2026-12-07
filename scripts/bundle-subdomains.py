from pathlib import Path
import shutil
p=Path(__file__).resolve().parents[1]
for name in ['app','user','support']:
 dest=p/'subdomains'/name
 for file in ['professional.css','account.css','account.js','features.js','support.js','brand.js','theme.js','motion.js','risvex-mark.png','risvex-loader.webp']:
  shutil.copy2(p/'public/assets'/file,dest/'assets'/file)
 if name=='app':shutil.copy2(p/'views/workspace.html',dest/'dashboard.html')
 if name=='support':shutil.copy2(p/'public/support.html',dest/'index.html')
 if name=='user':
  for page in ['login','signup','forgot-password','reset-password','verify-email','resend-verification']:shutil.copy2(p/'public'/page/'index.html',dest/page/'index.html')
  shutil.copy2(p/'public/login/index.html',dest/'index.html')
