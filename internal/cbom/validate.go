// SPDX-License-Identifier: Apache-2.0

package cbom

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

const (
	cyclonedxSchemaBaseURL = "http://cyclonedx.org/schema/"
	cyclonedx17MainSchema  = "bom-1.7.schema.json"
)

var bundledSchemaFiles = []string{
	"bom-1.7.schema.json",
	"cryptography-defs.schema.json",
	"jsf-0.82.schema.json",
	"spdx.schema.json",
}

// ValidateJSONDir validates a CycloneDX 1.7 CBOM JSON document offline against
// the CycloneDX schema files stored in schemaDir.
func ValidateJSONDir(cbomJSON []byte, schemaDir string) error {
	return ValidateJSONFS(cbomJSON, os.DirFS(schemaDir))
}

// ValidateJSONFS validates a CycloneDX 1.7 CBOM JSON document offline against
// the CycloneDX schema files stored in fsys.
func ValidateJSONFS(cbomJSON []byte, fsys fs.FS) error {
	compiler := jsonschema.NewCompiler()
	for _, name := range bundledSchemaFiles {
		raw, err := fs.ReadFile(fsys, name)
		if err != nil {
			return fmt.Errorf("read schema %s: %w", name, err)
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			return fmt.Errorf("parse schema %s: %w", name, err)
		}
		if err := compiler.AddResource(cyclonedxSchemaBaseURL+name, doc); err != nil {
			return fmt.Errorf("register schema %s: %w", name, err)
		}
	}

	sch, err := compiler.Compile(cyclonedxSchemaBaseURL + cyclonedx17MainSchema)
	if err != nil {
		return fmt.Errorf("compile CycloneDX 1.7 schema: %w", err)
	}

	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(cbomJSON))
	if err != nil {
		return fmt.Errorf("parse CBOM JSON: %w", err)
	}
	if err := sch.Validate(inst); err != nil {
		return fmt.Errorf("validate CBOM against CycloneDX 1.7 schema: %w", err)
	}
	return nil
}
