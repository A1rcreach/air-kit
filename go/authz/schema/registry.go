package schema

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// ResourceType declares a resource type's known attributes and relations for
// static schema validation.
type ResourceType struct {
	Name       string
	Attributes []string
	Relations  []string
}

// Registry holds all registered actions and resource types and enforces static
// schema invariants before the authorization engine starts.
type Registry struct {
	actions   map[string]ActionMeta
	resources map[string]ResourceType
}

// NewRegistry creates an empty schema registry.
func NewRegistry() *Registry {
	return &Registry{
		actions:   make(map[string]ActionMeta),
		resources: make(map[string]ResourceType),
	}
}

// RegisterResource registers a resource type definition.
func (r *Registry) RegisterResource(rt ResourceType) error {
	if rt.Name == "" || strings.ContainsAny(rt.Name, " \t\n\r*") {
		return fmt.Errorf("schema: invalid resource type name %q", rt.Name)
	}
	if _, exists := r.resources[rt.Name]; exists {
		return fmt.Errorf("schema: duplicate resource type %q", rt.Name)
	}
	rt.Attributes = uniqueSorted(rt.Attributes)
	rt.Relations = uniqueSorted(rt.Relations)
	r.resources[rt.Name] = rt
	return nil
}

// MustRegisterResource registers a resource type and panics on error.
func (r *Registry) MustRegisterResource(rt ResourceType) *Registry {
	if err := r.RegisterResource(rt); err != nil {
		panic(err)
	}
	return r
}

// RegisterAction validates and registers an ActionMeta.
func (r *Registry) RegisterAction(meta ActionMeta) error {
	if !meta.Valid() {
		return fmt.Errorf("schema: invalid action metadata for %q (mode=%s, effect=%s)", meta.Name, meta.Mode, meta.Effect)
	}
	if meta.Effect == 0 {
		meta.Effect = EffectRead
	}
	if _, exists := r.actions[meta.Name]; exists {
		return fmt.Errorf("schema: duplicate action %q", meta.Name)
	}
	if len(meta.AllowedRelations) > 0 && meta.Mode != ModeAuthorized {
		return fmt.Errorf("schema: action %q declares AllowedRelations but mode is %s (must be authorized)", meta.Name, meta.Mode)
	}
	if meta.ExplicitOnly && meta.Mode != ModeAuthorized {
		return fmt.Errorf("schema: action %q declares ExplicitOnly but mode is %s (must be authorized)", meta.Name, meta.Mode)
	}
	for _, rel := range meta.AllowedRelations {
		if rel == "" || strings.ContainsAny(rel, " \t\n\r") {
			return fmt.Errorf("schema: action %q has invalid relation %q", meta.Name, rel)
		}
	}
	for _, f := range meta.DeclaredFields {
		if f == "" || strings.ContainsAny(f, " \t\n\r*") {
			return fmt.Errorf("schema: action %q has invalid declared field %q", meta.Name, f)
		}
	}
	meta.AllowedRelations = uniqueSorted(meta.AllowedRelations)
	meta.DeclaredFields = uniqueSorted(meta.DeclaredFields)
	r.actions[meta.Name] = meta
	return nil
}

// MustRegisterAction registers an action and panics on error.
func (r *Registry) MustRegisterAction(meta ActionMeta) *Registry {
	if err := r.RegisterAction(meta); err != nil {
		panic(err)
	}
	return r
}

// Lookup returns the ActionMeta for action, if registered.
func (r *Registry) Lookup(action string) (ActionMeta, bool) {
	if r == nil {
		return ActionMeta{}, false
	}
	m, ok := r.actions[action]
	return m, ok
}

// Resource returns the ResourceType definition for name, if registered.
func (r *Registry) Resource(name string) (ResourceType, bool) {
	if r == nil {
		return ResourceType{}, false
	}
	rt, ok := r.resources[name]
	return rt, ok
}

// Actions returns a shallow copy of all registered ActionMetas.
func (r *Registry) Actions() map[string]ActionMeta {
	if r == nil {
		return nil
	}
	return maps.Clone(r.actions)
}

// Validate checks cross-action and resource-type invariants across the registry.
func (r *Registry) Validate() error {
	if r == nil || len(r.actions) == 0 {
		return fmt.Errorf("schema: registry has no registered actions")
	}
	for name, meta := range r.actions {
		if meta.ItemAction != "" {
			itemMeta, ok := r.actions[meta.ItemAction]
			if !ok {
				return fmt.Errorf("schema: action %q references unknown ItemAction %q", name, meta.ItemAction)
			}
			if !itemMeta.Delegable() {
				return fmt.Errorf("schema: action %q references non-delegable ItemAction %q", name, meta.ItemAction)
			}
		}
		if meta.ResourceType != "" && len(r.resources) > 0 {
			rt, ok := r.resources[meta.ResourceType]
			if !ok {
				return fmt.Errorf("schema: action %q references unknown ResourceType %q", name, meta.ResourceType)
			}
			if len(rt.Relations) > 0 {
				for _, rel := range meta.AllowedRelations {
					if !slices.Contains(rt.Relations, rel) {
						return fmt.Errorf("schema: action %q uses undeclared relation %q for resource type %q", name, rel, meta.ResourceType)
					}
				}
			}
		}
	}
	return nil
}

// Expand expands a slice of action patterns against the registry's delegable
// actions. ExplicitOnly actions are included only when named explicitly.
func (r *Registry) Expand(patterns []string) []string {
	var out []string
	for _, pat := range patterns {
		if !ValidActionPattern(pat) {
			continue
		}
		if pat == "*" || strings.HasSuffix(pat, "*") {
			for name, meta := range r.actions {
				if !meta.Delegable() {
					continue
				}
				if MatchPattern(pat, name, meta.ExplicitOnly) {
					out = append(out, name)
				}
			}
			continue
		}
		if meta, ok := r.actions[pat]; ok && meta.Delegable() {
			out = append(out, pat)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// ValidateFields checks that all fields in fs are declared by action (when the
// action declares DeclaredFields).
func (r *Registry) ValidateFields(action string, fs FieldSet) error {
	meta, ok := r.Lookup(action)
	if !ok {
		return fmt.Errorf("schema: unknown action %q", action)
	}
	if !fs.IsSet() {
		return fmt.Errorf("schema: FieldSet is unset")
	}
	if fs.IsAll() || len(meta.DeclaredFields) == 0 {
		return nil
	}
	for _, f := range fs.list {
		if !slices.Contains(meta.DeclaredFields, f) {
			return fmt.Errorf("schema: action %q does not declare field %q", action, f)
		}
	}
	return nil
}
