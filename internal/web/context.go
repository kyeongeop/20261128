package web

import "context"

type sessionContextKey struct{}

func withSession(parent context.Context, sess Session) context.Context {
	return context.WithValue(parent, sessionContextKey{}, sess)
}

func sessionFrom(ctx context.Context) (Session, bool) {
	sess, ok := ctx.Value(sessionContextKey{}).(Session)
	return sess, ok
}
