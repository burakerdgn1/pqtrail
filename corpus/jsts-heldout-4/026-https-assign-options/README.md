# 026-https-assign-options

`https.createServer` sees later assignments on the options object: minVersion becomes TLSv1.2 (with max TLSv1.2) and the cipher becomes ECDHE-ECDSA-AES256-GCM-SHA384.
Category: tls
