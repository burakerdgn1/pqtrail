# 049-hard-param-single-caller

Hard case: algorithm is a function parameter; the only caller passes the constant `'sha1'`.
Interprocedural flow is out of scope by convention, so expected UNRESOLVED (primitive hash).
