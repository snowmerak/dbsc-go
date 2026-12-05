package sessionauth

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/snowmerak/dbsc-go/lib/protocol"
	"github.com/snowmerak/dbsc-go/lib/session"
)

// CookieSettings keeps the issued cookie and its DBSC credentials in sync.
type CookieSettings struct {
	Name, Path, RegistrationPath, RefreshPath string
	SameSite                                  http.SameSite
}

func (c CookieSettings) WithDefaults() (CookieSettings, error) {
	if c.Name == "" {
		c.Name = "session_id"
	}
	if c.Path == "" {
		c.Path = "/"
	}
	if c.RegistrationPath == "" {
		c.RegistrationPath = "/dbsc/register"
	}
	if c.RefreshPath == "" {
		c.RefreshPath = "/dbsc/refresh"
	}
	if c.SameSite == 0 {
		c.SameSite = http.SameSiteLaxMode
	}
	if c.SameSite < http.SameSiteDefaultMode || c.SameSite > http.SameSiteNoneMode {
		return c, fmt.Errorf("dbsc: invalid SameSite mode")
	}
	for _, p := range []string{c.Path, c.RegistrationPath, c.RefreshPath} {
		u, err := url.ParseRequestURI(p)
		if err != nil || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || u.Path != p || u.RawQuery != "" {
			return c, fmt.Errorf("dbsc: invalid cookie or endpoint path")
		}
	}
	if c.RegistrationPath == c.RefreshPath {
		return c, fmt.Errorf("dbsc: registration and refresh paths must differ")
	}
	if !cookiePathMatches(c.Path, c.RegistrationPath) {
		return c, fmt.Errorf("dbsc: cookie path does not cover the registration endpoint")
	}
	if strings.HasPrefix(strings.ToLower(c.Name), "__host-") && c.Path != "/" {
		return c, fmt.Errorf("dbsc: a __Host- cookie requires Path=/")
	}
	if err := c.cookie("", 0).Valid(); err != nil {
		return c, fmt.Errorf("dbsc: invalid cookie configuration: %w", err)
	}
	return c, nil
}

func cookiePathMatches(cookiePath, requestPath string) bool {
	if cookiePath == requestPath || strings.HasSuffix(cookiePath, "/") && strings.HasPrefix(requestPath, cookiePath) {
		return true
	}
	return strings.HasPrefix(requestPath, cookiePath+"/")
}

// ParseSameSite translates the Fiber configuration into the shared cookie mode.
func ParseSameSite(mode string) (http.SameSite, error) {
	switch strings.ToLower(mode) {
	case "", "lax":
		return http.SameSiteLaxMode, nil
	case "strict":
		return http.SameSiteStrictMode, nil
	case "none":
		return http.SameSiteNoneMode, nil
	case "disabled":
		return http.SameSiteDefaultMode, nil
	default:
		return 0, fmt.Errorf("dbsc: invalid SameSite mode")
	}
}

func (c CookieSettings) cookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name: c.Name, Value: value, Path: c.Path, Secure: true, HttpOnly: true,
		SameSite: c.SameSite, MaxAge: maxAge,
	}
}

func (c CookieSettings) Header(value string, ttl time.Duration) string {
	return c.cookie(value, CookieMaxAge(ttl)).String()
}

func (c CookieSettings) Instruction(sess *session.Session) *protocol.SessionInstruction {
	_, attributes, _ := strings.Cut(c.cookie("", 0).String(), "; ")
	return &protocol.SessionInstruction{
		SessionIdentifier: sess.ID,
		RefreshURL:        c.RefreshPath,
		Scope:             &protocol.SessionScope{Origin: sess.Cookie.Origin, IncludeSite: false},
		Credentials: []protocol.SessionCredential{
			{Type: "cookie", Name: c.Name, Attributes: attributes},
		},
	}
}
