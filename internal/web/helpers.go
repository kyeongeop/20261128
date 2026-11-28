package web

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
)

func decodeJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func itoa(n int) string {
	return strconv.Itoa(n)
}
