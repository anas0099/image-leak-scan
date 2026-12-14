# A deliberately leaky task image, used to demonstrate image-leak-scan.
FROM alpine:3.21

RUN apk add --no-cache bash git python3

WORKDIR /app
COPY stats.py fix.patch ./

# Rebuild the project history the way repository tasks often do: the upstream fix is
# committed, then the checkout is reset to the commit before it. The reset moves HEAD,
# but the fix stays on a branch, in the reflog and in ORIG_HEAD.
RUN git init -q -b main \
 && git add stats.py \
 && GIT_AUTHOR_DATE=2024-03-01T12:00:00Z GIT_COMMITTER_DATE=2024-03-01T12:00:00Z \
    git -c user.name=Upstream -c user.email=dev@example.com commit -qm "Add median()" \
 && git apply fix.patch \
 && GIT_AUTHOR_DATE=2024-03-08T12:00:00Z GIT_COMMITTER_DATE=2024-03-08T12:00:00Z \
    git -c user.name=Upstream -c user.email=dev@example.com \
    commit -qam "Fix median() for even-length lists" \
 && git branch upstream-main \
 && git reset -q --hard HEAD~1

# The patch is deleted, but only in a new layer: the COPY layer above still holds it.
RUN rm fix.patch
