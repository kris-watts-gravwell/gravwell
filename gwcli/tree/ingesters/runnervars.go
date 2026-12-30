/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package ingesters

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/gravwell/gravwell/v4/client/types"
)

// An assignment is one NAME=VALUE argument.
type assignment struct {
	name  string
	value string
}

// parseAssignments splits NAME=VALUE arguments. The value is everything after the first '=', kept as typed.
func parseAssignments(flag string, args []string) ([]assignment, error) {
	out := make([]assignment, 0, len(args))
	for _, arg := range args {
		name, value, found := strings.Cut(arg, "=")
		if name = strings.TrimSpace(name); !found || name == "" {
			return nil, fmt.Errorf("--%s takes NAME=VALUE, not %q", flag, arg)
		}
		out = append(out, assignment{name: name, value: value})
	}
	return out, nil
}

// readValueFiles replaces each assignment's value, a path, with that file's contents less one trailing line break.
// It lets a secret reach a runner without appearing on a command line or in shell history.
func readValueFiles(flag string, from []assignment) ([]assignment, error) {
	out := make([]assignment, len(from))
	for i, a := range from {
		b, err := os.ReadFile(a.value)
		if err != nil {
			return nil, fmt.Errorf("--%s %s: %w", flag, a.name, err)
		}
		v := strings.TrimSuffix(string(b), "\n")
		out[i] = assignment{name: a.name, value: strings.TrimSuffix(v, "\r")}
	}
	return out, nil
}

// variableChanges is what a command asks to change among a runner's variables.
type variableChanges struct {
	set     []assignment // literal values
	secrets []assignment // secret variable = ID of a stored secret to fill it from
	unset   []string
}

func (c variableChanges) empty() bool {
	return len(c.set) == 0 && len(c.secrets) == 0 && len(c.unset) == 0
}

// buildVariables turns the changes a command asks for into the Variables of a request.
//
// vars is the kind's prototype for a new runner, or the runner's own variables for an update.
//
// A request's Variables replaces every value a runner sets, so an update can't send only what changed:
// with keep, every variable that isn't being changed is sent back as it was read. A secret is the exception.
// The API never returns one, and keeps the stored value when its entry carries no Value.
//
// The API ignores a name that isn't a variable of the kind, which would turn a typo into a silent no-op,
// so unknown names are refused here.
func buildVariables(kind string, vars []types.IngesterConfigVariable, ch variableChanges, keep bool) ([]types.IngesterRunnerRequestVariable, error) {
	byName := make(map[string]types.IngesterConfigVariable, len(vars))
	names := make([]string, 0, len(vars))
	for _, v := range vars {
		byName[v.Name] = v
		names = append(names, clean(v.Name))
	}
	slices.Sort(names)
	lookup := func(name string) (types.IngesterConfigVariable, error) {
		v, ok := byName[name]
		if !ok {
			return v, fmt.Errorf("kind %s has no variable %q; its variables are: %s",
				clean(kind), clean(name), strings.Join(names, ", "))
		}
		if !v.Configurable() {
			return v, fmt.Errorf("variable %s is a %s, which can't be configured through the API", clean(name), clean(v.Type))
		}
		return v, nil
	}

	changed := make(map[string]types.IngesterRunnerRequestVariable)
	claim := func(name string) error {
		if _, dup := changed[name]; dup {
			return fmt.Errorf("variable %s is changed more than once", clean(name))
		}
		return nil
	}
	for _, a := range ch.set {
		v, err := lookup(a.name)
		if err != nil {
			return nil, err
		} else if err = claim(a.name); err != nil {
			return nil, err
		}
		val, err := types.ParseIngesterVariableValue(v.Type, a.value)
		if err != nil {
			// the value is left out of the message: it may be a secret typed against the wrong variable
			return nil, fmt.Errorf("variable %s takes a %s, and the value given isn't one", clean(a.name), clean(v.Type))
		}
		rv := types.IngesterRunnerRequestVariable{Name: a.name, Value: val}
		if v.Type == types.IngesterVarSecret && keep {
			// a literal replaces a reference to a stored secret, which the API refuses to hold beside a value
			rv.Metadata = map[string]string{}
		}
		changed[a.name] = rv
	}
	for _, a := range ch.secrets {
		v, err := lookup(a.name)
		if err != nil {
			return nil, err
		} else if err = claim(a.name); err != nil {
			return nil, err
		}
		if v.Type != types.IngesterVarSecret {
			return nil, fmt.Errorf("variable %s is a %s; only a secret can be filled from a stored secret", clean(a.name), clean(v.Type))
		}
		id := strings.TrimSpace(a.value)
		if id == "" {
			return nil, fmt.Errorf("variable %s needs the ID of a stored secret", clean(a.name))
		}
		changed[a.name] = types.IngesterRunnerRequestVariable{Name: a.name, Metadata: map[string]string{
			types.IngesterVarSecretID:      id,
			types.IngesterVarSecretEnabled: "true",
		}}
	}
	for _, name := range ch.unset {
		v, err := lookup(name)
		if err != nil {
			return nil, err
		} else if err = claim(name); err != nil {
			return nil, err
		}
		rv := types.IngesterRunnerRequestVariable{Name: name}
		if v.Type == types.IngesterVarSecret {
			// leaving a secret's Value out keeps it; an empty string is what clears it
			rv.Value = ""
			rv.Metadata = map[string]string{}
		}
		changed[name] = rv
	}

	out := make([]types.IngesterRunnerRequestVariable, 0, len(vars))
	for _, v := range vars {
		if rv, ok := changed[v.Name]; ok {
			out = append(out, rv)
		} else if keep && v.Configurable() {
			out = append(out, types.IngesterRunnerRequestVariable{Name: v.Name, Value: v.RequestValue()})
		}
	}
	return out, nil
}

var errNoChanges = errors.New("nothing to change: give at least one flag")
