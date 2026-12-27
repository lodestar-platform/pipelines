# The rules of exceptions.kubescape[].resources, for ../project-checks.sh (through run.sh) and scan-k8s.sh. The input
# is the list of Kubescape's exceptions. scan-k8s.sh escapes and anchors what passes here.

def word($re): type == "string" and test("\\A(?:" + $re + ")\\z");

# A kind that stands for who gets rights, not for the rights: its entry would also cover a role bound later.
def names_a_binding:
  any(.[] | objects | .resources | arrays | .[] | objects | .kind | strings | ascii_downcase;
    IN("rolebinding", "clusterrolebinding", "serviceaccount", "user", "group"));

def dns_label: "[a-z0-9]([a-z0-9-]*[a-z0-9])?";

# Kubernetes' own rules: a Role or ClusterRole is named as a part of a path, everything else as a DNS subdomain.
def named($kind):
  if $kind == "Role" or $kind == "ClusterRole" then word("[^/%[:cntrl:]]+") and . != "." and . != ".."
  else word(dns_label + "(\\." + dns_label + ")*") and length <= 253
  end;

# An unknown key too: with a misspelt "resources" the entry would count for every resource.
def resources_are_exact:
  all(.[] | objects; (keys - ["id", "reason", "resources"]) == [])
  and all(.[] | objects | select(has("resources")) | .resources;
    type == "array" and length > 0 and all(.[];
      type == "object" and (keys - ["kind", "name", "namespace"]) == []
      and (.kind | word("[A-Z][A-Za-z0-9]*"))
      and (.kind as $kind | .name | named($kind))
      and ((has("namespace") | not) or (.namespace | word(dns_label) and length <= 63))));

def binding_refused:
  "exceptions.kubescape: name the Role or ClusterRole in resources, not a binding or a subject: a binding's entry would also cover a role bound later";
def resources_refused:
  "exceptions.kubescape: resources is a list, not empty, of {kind, name} and if wanted namespace, each an exact name as Kubernetes allows it; leave resources out to except the control for every resource";
