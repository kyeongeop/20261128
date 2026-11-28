package httpapi

import "context"

type memberContextKey struct{}

func withMember(ctx context.Context, member Member) context.Context {
	return context.WithValue(ctx, memberContextKey{}, member)
}

func memberFrom(ctx context.Context) Member {
	member, _ := ctx.Value(memberContextKey{}).(Member)
	return member
}
