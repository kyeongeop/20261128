package audit

import (
	"archive/tar"
	"encoding/json"
	"io"
	"time"
)

// ExportTar writes one tar archive containing:
//   - events.ndjson : every event in original order, secret fields redacted;
//   - manifest.json : export metadata and the event count.
func ExportTar(out io.Writer, events []Event, exportedAt time.Time) error {
	tw := tar.NewWriter(out)
	defer tw.Close()

	body, err := encodeNDJSON(events)
	if err != nil {
		return err
	}
	if err := writeTarFile(tw, "events.ndjson", body, exportedAt); err != nil {
		return err
	}

	manifest := map[string]any{
		"exportedAt": exportedAt.UTC().Format(time.RFC3339Nano),
		"count":      len(events),
		"format":     "ndjson",
		"redaction":  "secret-class fields replaced with " + RedactedMarker,
	}
	manifestBody, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	return writeTarFile(tw, "manifest.json", append(manifestBody, '\n'), exportedAt)
}

func encodeNDJSON(events []Event) ([]byte, error) {
	var buf []byte
	for _, event := range events {
		raw, err := json.Marshal(event)
		if err != nil {
			return nil, err
		}
		buf = append(buf, raw...)
		buf = append(buf, '\n')
	}
	return buf, nil
}

func writeTarFile(tw *tar.Writer, name string, body []byte, at time.Time) error {
	header := &tar.Header{
		Name:    name,
		Mode:    0o644,
		Size:    int64(len(body)),
		ModTime: at,
	}
	if err := tw.WriteHeader(header); err != nil {
		return err
	}
	_, err := tw.Write(body)
	return err
}
