package laravelgoogle2fa_test

import (
	"github.com/bowerbird-si/laravel-go-google2fa/laravelgoogle2fa"
	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

// Example registers the package and adds PHP's session-backed OTP middleware to a route.
func Example() {
	_ = laravel.Options{
		Packages: []laravel.Package{
			laravelgoogle2fa.New(func(c *laravelgoogle2fa.Config) {
				c.Lifetime = 10
			}),
		},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Append(auth.Session[fixtureUser]{})
		},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Middleware(auth.Authenticate{}, laravelgoogle2fa.Middleware[fixtureUser]{}).
					Post("/settings", func(*web.Request) *web.Response {
						return web.NoContent()
					})
			},
		},
	}
}
