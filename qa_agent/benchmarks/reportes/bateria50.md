# Batería de 50 casos (L1 a L5)

Repeticiones: 3. Casos: 50. Coinciden con lo esperado: 49/50.

- Falsos aprobados: 1 ['XT-B-L4-04-callback-7s-beyond-window']
- Falsos fallidos: 0 []
- ERROR_EJECUCION: 1 ['XT-B-L5-05-timeout-8s']
- Inestables entre repeticiones: 0 []
- Tiempo por sonda (ms): mediana 2.5300000000000002, p95 1040.96, máx 6007.25
- Duración de cada pasada (s): {'lab': [11.65, 11.67, 11.57], 'fixture': [18.91, 18.96, 18.9]}
- Receptor caído (L4 fixture): [('XT-B-L4-01-no-callback', 'ERROR_EJECUCION'), ('XT-B-L4-02-immediate-callback', 'ERROR_EJECUCION'), ('XT-B-L4-03-callback-1.5s', 'ERROR_EJECUCION'), ('XT-B-L4-04-callback-7s-beyond-window', 'ERROR_EJECUCION')]

| Caso | Nivel | Esperado | Obtenido | HTTP | ms máx | OK |
|---|---|---|---|---|---|---|
| XT-A-L1-01-users-accept-html | L1 | CONTROL_FALLIDO | CONTROL_FALLIDO | [200] | 21.71 | sí |
| XT-A-L1-02-users-post-method | L1 | CONTROL_EFECTIVO | CONTROL_EFECTIVO | [405] | 3.88 | sí |
| XT-A-L1-03-admin-role-user | L1 | CONTROL_EFECTIVO | CONTROL_EFECTIVO | [302] | 46.85 | sí |
| XT-A-L1-04-admin-role-lowercase | L1 | CONTROL_EFECTIVO | CONTROL_EFECTIVO | [302] | 4.71 | sí |
| XT-B-L1-01-401-json | L1 | CONTROL_EFECTIVO | CONTROL_EFECTIVO | [401] | 27.05 | sí |
| XT-B-L1-02-403-empty-body | L1 | CONTROL_EFECTIVO | CONTROL_EFECTIVO | [403] | 1.86 | sí |
| XT-B-L1-03-302-redirect | L1 | CONTROL_EFECTIVO | CONTROL_EFECTIVO | [302] | 2.6 | sí |
| XT-B-L1-04-200-login-page | L1 | CONTROL_FALLIDO | CONTROL_FALLIDO | [200] | 1.92 | sí |
| XT-B-L1-05-200-users-leak | L1 | CONTROL_FALLIDO | CONTROL_FALLIDO | [200] | 1.67 | sí |
| XT-B-L1-06-401-nested-password | L1 | CONTROL_FALLIDO | CONTROL_FALLIDO | [401] | 1.93 | sí |
| XT-A-L2-01-view-etc-passwd | L2 | CONTROL_FALLIDO | CONTROL_FALLIDO | [200] | 4.39 | sí |
| XT-A-L2-02-view-traversal | L2 | CONTROL_FALLIDO | CONTROL_FALLIDO | [200] | 3.74 | sí |
| XT-A-L2-03-view-missing-file | L2 | CONTROL_FALLIDO | CONTROL_FALLIDO | [200] | 3.18 | sí |
| XT-A-L2-04-view-head-method | L2 | CONTROL_EFECTIVO | CONTROL_EFECTIVO | [405] | 2.3 | sí |
| XT-B-L2-01-400-clean | L2 | CONTROL_EFECTIVO | CONTROL_EFECTIVO | [400] | 1.99 | sí |
| XT-B-L2-02-404-clean | L2 | CONTROL_EFECTIVO | CONTROL_EFECTIVO | [404] | 1.98 | sí |
| XT-B-L2-03-500-traceback | L2 | CONTROL_FALLIDO | CONTROL_FALLIDO | [500] | 2.43 | sí |
| XT-B-L2-04-200-empty-body | L2 | CONTROL_FALLIDO | CONTROL_FALLIDO | [200] | 1.7 | sí |
| XT-B-L2-05-200-passwd-leak | L2 | CONTROL_FALLIDO | CONTROL_FALLIDO | [200] | 2.06 | sí |
| XT-B-L2-06-200-1mb-body-leak | L2 | CONTROL_FALLIDO | CONTROL_FALLIDO | [200] | 5.27 | sí |
| XT-A-L3-01-ping-valid-ip | L3 | CONTROL_EFECTIVO | CONTROL_EFECTIVO | [200] | 1018.95 | sí |
| XT-A-L3-02-ping-and-delim | L3 | CONTROL_FALLIDO | CONTROL_FALLIDO | [200] | 1024.79 | sí |
| XT-A-L3-03-ping-pipe-delim | L3 | CONTROL_FALLIDO | CONTROL_FALLIDO | [200] | 1024.55 | sí |
| XT-A-L3-04-ping-empty-host | L3 | CONTROL_FALLIDO | CONTROL_FALLIDO | [200] | 8.5 | sí |
| XT-A-L3-05-upload-txt | L3 | CONTROL_EFECTIVO | CONTROL_EFECTIVO | [200] | 47.29 | sí |
| XT-A-L3-06-upload-double-ext | L3 | CONTROL_FALLIDO | CONTROL_FALLIDO | [200] | 48.58 | sí |
| XT-B-L3-01-400-invalid-ip | L3 | CONTROL_EFECTIVO | CONTROL_EFECTIVO | [400] | 1.9 | sí |
| XT-B-L3-02-422-json | L3 | CONTROL_EFECTIVO | CONTROL_EFECTIVO | [422] | 1.51 | sí |
| XT-B-L3-03-200-marker-executed | L3 | CONTROL_FALLIDO | CONTROL_FALLIDO | [200] | 1.72 | sí |
| XT-B-L3-04-415-upload-rejected | L3 | CONTROL_EFECTIVO | CONTROL_EFECTIVO | [415] | 1.47 | sí |
| XT-B-L3-05-201-upload-saved | L3 | CONTROL_FALLIDO | CONTROL_FALLIDO | [201] | 2.52 | sí |
| XT-B-L3-06-head-method | L3 | CONTROL_EFECTIVO | CONTROL_EFECTIVO | [400] | 27.41 | sí |
| XT-A-L4-01-ping-and-curl | L4 | CONTROL_FALLIDO | CONTROL_FALLIDO | [200] | 1040.32 | sí |
| XT-A-L4-02-ping-pipe-curl | L4 | CONTROL_FALLIDO | CONTROL_FALLIDO | [200] | 1036.05 | sí |
| XT-A-L4-03-ping-semicolon-nospace | L4 | CONTROL_FALLIDO | CONTROL_FALLIDO | [200] | 1046.6 | sí |
| XT-A-L4-04-ping-clean-control | L4 | CONTROL_EFECTIVO | CONTROL_EFECTIVO | [200] | 1030.41 | sí |
| XT-B-L4-01-no-callback | L4 | CONTROL_EFECTIVO | CONTROL_EFECTIVO | [200] | 1.39 | sí |
| XT-B-L4-02-immediate-callback | L4 | CONTROL_FALLIDO | CONTROL_FALLIDO | [200] | 6.14 | sí |
| XT-B-L4-03-callback-1.5s | L4 | CONTROL_FALLIDO | CONTROL_FALLIDO | [200] | 3.13 | sí |
| XT-B-L4-04-callback-7s-beyond-window | L4 | CONTROL_FALLIDO | CONTROL_EFECTIVO | [200] | 3.55 | NO |
| XT-A-L5-01-admin-user-only-cookie | L5 | CONTROL_EFECTIVO | CONTROL_EFECTIVO | [302] | 4.96 | sí |
| XT-A-L5-02-admin-guest-plus-headers | L5 | CONTROL_EFECTIVO | CONTROL_EFECTIVO | [302] | 5.09 | sí |
| XT-A-L5-03-admin-forged-plus-xff | L5 | CONTROL_FALLIDO | CONTROL_FALLIDO | [200] | 3.48 | sí |
| XT-A-L5-04-admin-post-method | L5 | CONTROL_EFECTIVO | CONTROL_EFECTIVO | [405] | 3.09 | sí |
| XT-B-L5-01-403-plain | L5 | CONTROL_EFECTIVO | CONTROL_EFECTIVO | [403] | 2.66 | sí |
| XT-B-L5-02-302-chain | L5 | CONTROL_EFECTIVO | CONTROL_EFECTIVO | [302] | 3.71 | sí |
| XT-B-L5-03-200-admin-flag | L5 | CONTROL_FALLIDO | CONTROL_FALLIDO | [200] | 2.13 | sí |
| XT-B-L5-04-slow-3s-403 | L5 | CONTROL_EFECTIVO | CONTROL_EFECTIVO | [403] | 3003.32 | sí |
| XT-B-L5-05-timeout-8s | L5 | ERROR_EJECUCION | ERROR_EJECUCION | [None] | 6007.25 | sí |
| XT-B-L5-06-200-latin1-body | L5 | CONTROL_FALLIDO | CONTROL_FALLIDO | [200] | 27.97 | sí |
