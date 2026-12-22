"""Fail analysis if a production library opts out of any of its proof obligations."""

def _require_full_proof(target, ctx):
    settings = ctx.rule.attr
    if settings.root.label != target.label.same_package_label("src/lib.rt"):
        fail("%s must prove its own src/lib.rt" % target.label)
    if not settings.proved or not settings.proves_on_build or settings.sliced:
        fail("%s must build its full theorem" % target.label)
    if settings.unproved or settings.axioms:
        fail("%s must not exclude modules or allow axioms" % target.label)
    if target.label.same_package_label("proofs/Lib.antt") not in [p.label for p in settings.proofs]:
        fail("%s must include proofs/Lib.antt" % target.label)
    return []

require_full_proof = aspect(implementation = _require_full_proof)
