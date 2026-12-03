import itertools, sys
sys.path.insert(0, ".")
from analyzer import analyze_config, rank_configs, PREDEFINED_CONFIGS, get_risk_level
def cfg(mode, pw, wps, fw, guest="Disabled"):
    return {"ssid":"t","mode":mode,"password":pw,"wps":wps,"firmware":fw,"guest":guest}
s=lambda *a: analyze_config(cfg(*a))["score"]
t1=analyze_config(cfg("Open","No Password","Enabled","Outdated")); print("T1",t1["score"],t1["risk"])
t2=analyze_config(cfg("WPA2-Personal","Weak","Enabled","Outdated")); print("T2",t2["score"],t2["risk"])
t3=analyze_config(cfg("WPA2-Personal","Strong","Disabled","Updated")); print("T3",t3["score"],t3["risk"])
t4=analyze_config(cfg("WPA3-Personal","Strong","Disabled","Updated")); print("T4",t4["score"],t4["risk"])
assert t1["risk"]=="Critical" and t2["score"]>t1["score"] and t3["score"]>=80 and t4["score"]>=90
modes=["Open","WPA2-Personal","WPA3-Personal"]; pws=["Weak","Medium","Strong"]; n=0
for pw,wps,fw,g in itertools.product(pws,["Enabled","Disabled"],["Updated","Outdated"],["Enabled","Disabled"]):
    o,w2,w3=(s(m,pw,wps,fw,g) for m in modes)
    assert o<w2<w3,(pw,wps,fw,g,o,w2,w3)
    for m in modes[1:]:
        x=s(m,pw,wps,fw,g); assert 0<=x<=100
        if pw!="Strong": assert s(m,pws[pws.index(pw)+1],wps,fw,g)>=x
        if wps=="Enabled": assert s(m,pw,"Disabled",fw,g)>=x
        if fw=="Outdated": assert s(m,pw,wps,"Updated",g)>=x
        if g=="Disabled": assert s(m,pw,wps,fw,"Enabled")>=x
        n+=1
rows=rank_configs(PREDEFINED_CONFIGS)
for r in rows:
    c=next(c for c in PREDEFINED_CONFIGS if c["ssid"]==r["Network Name"])
    assert analyze_config(c)["score"]==r["Security Score"]
    print(r["Rank"],r["Network Name"],r["Security Score"],r["Risk Level"])
assert [r["Security Score"] for r in rows]==sorted([r["Security Score"] for r in rows],reverse=True)
assert [get_risk_level(x) for x in (0,39,40,59,60,79,80,89,90,100)]==["Critical","Critical","High","High","Medium","Medium","Low","Low","Very Low","Very Low"]
print("ALL PASSED,",n,"combinations checked")
