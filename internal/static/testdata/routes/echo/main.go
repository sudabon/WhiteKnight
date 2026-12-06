package main

type echoContext interface {
	Param(string) string
}

type echoGroup interface {
	Group(string) echoGroup
	GET(string, func(echoContext) error)
	POST(string, func(echoContext) error)
	Any(string, func(echoContext) error)
}

func registerRoutes(e echoGroup) {
	api := e.Group("/api")
	v1 := api.Group("/v1")
	v1.GET("/orders/:id", getOrder)
	e.Any("/ping", ping)
}

func getOrder(c echoContext) error { return nil }
func ping(c echoContext) error     { return nil }
