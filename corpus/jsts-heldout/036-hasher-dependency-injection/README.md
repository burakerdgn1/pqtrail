# 036-hasher-dependency-injection

Category: bcrypt. `bcryptjs` behind an injected interface. Only the two library calls count; `this.hasher.hash(...)` and `this.hasher.compare(...)` are calls to an application interface.
