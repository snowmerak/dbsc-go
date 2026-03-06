package protocol

// SessionInstruction represents the JSON session instruction format (§9.6).
// This is the response body from registration and refresh endpoints.
//
// Example JSON:
//
//	{
//	  "session_identifier": "session_id",
//	  "refresh_url": "/RefreshEndpoint",
//	  "scope": { ... },
//	  "credentials": [ ... ]
//	}
type SessionInstruction struct {
	// SessionIdentifier is a unique identifier for the session.
	// Required except when Continue is false.
	SessionIdentifier string `json:"session_identifier"`

	// RefreshURL is the URL for future refresh requests (absolute or relative).
	// Optional; if absent, the request URL is used.
	RefreshURL string `json:"refresh_url,omitempty"`

	// Continue indicates whether the session should continue to apply.
	// Setting to false terminates the session.
	// Optional; defaults to true if absent.
	Continue *bool `json:"continue,omitempty"`

	// Scope describes the resources covered by the session.
	// Required except when Continue is false.
	Scope *SessionScope `json:"scope,omitempty"`

	// Credentials lists the cookies protected by this session.
	// Required except when Continue is false.
	Credentials []SessionCredential `json:"credentials,omitempty"`

	// AllowedRefreshInitiators lists out-of-scope hosts allowed to initiate DBSC refreshes.
	// Optional; defaults to an empty list.
	AllowedRefreshInitiators []string `json:"allowed_refresh_initiators,omitempty"`
}

// SessionScope represents the JSON session scope instruction format (§9.7).
type SessionScope struct {
	// Origin is the origin or site that the session applies to.
	// Optional; defaults to the origin of the URL serving the instructions.
	Origin string `json:"origin,omitempty"`

	// IncludeSite indicates if the session is site-scoped (true) or origin-scoped (false).
	// Required.
	IncludeSite bool `json:"include_site"`

	// ScopeSpecification is a list of rules modifying the default scope.
	// Optional; defaults to an empty list.
	ScopeSpecification []ScopeRule `json:"scope_specification,omitempty"`
}

// ScopeRule represents a JSON session scope rule (§9.8).
type ScopeRule struct {
	// Type is "include" or "exclude", defining whether destinations are added or removed.
	// Required.
	Type string `json:"type"`

	// Domain is the domain pattern to match. Supports wildcards (e.g., "*.example.com").
	// Optional; defaults to "*" (all domains).
	Domain string `json:"domain,omitempty"`

	// Path is the path prefix to match.
	// Optional; defaults to "/" (all paths).
	Path string `json:"path,omitempty"`
}

// SessionCredential represents the JSON session credentials format (§9.9).
type SessionCredential struct {
	// Type is the kind of credential. Must be "cookie".
	// Required.
	Type string `json:"type"`

	// Name is the name of the bound cookie.
	// Required; must be non-empty.
	Name string `json:"name"`

	// Attributes contains the expected attributes of the protected cookie
	// (e.g., "Domain=example.com; Path=/; Secure; HttpOnly; SameSite=None").
	// Optional; defaults to empty string.
	Attributes string `json:"attributes,omitempty"`
}
