package example

findings contains f if {
	f := finding("DUP", 1)
}

findings contains f if {
	f := finding("DUP", 2)
}

unrelated if {
	"UNRELATED" == "UNRELATED"
}
