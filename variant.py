import sys
p="crates/oas-learnd/src/http/mod.rs"
s=open(p).read()
def r(a,b):
    global s
    assert s.count(a)==1,a
    s=s.replace(a,b)
v=sys.argv[1]
if v=="entry":
    r("""            let number = idle.next;""","""            if idle.wanted > idle.closing {
                idle.closing = idle.closing.saturating_add(1);
                return Next::PlaceIsWanted;
            }
            let number = idle.next;""")
elif v=="begun":
    r("""            if !begins {
                return""","""            if begins || !begins {
                return""")
elif v=="peek":
    r("let silent = !matches!(stream.peek(&mut [0]), Ok(1..));","let silent = true;")
elif v=="list":
    r("(silent || !first)","(silent && !first)")
open(p,"w").write(s)
