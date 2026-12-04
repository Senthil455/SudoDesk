import { useSearchParams } from "react-router-dom";
import { Binary, Braces, FileBadge, Fingerprint, KeyRound } from "lucide-react";
import { PageHeader } from "@/components/layout/page-header";
import { Card, CardContent } from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  CertificatePanel,
  EncodePanel,
  HashPanel,
  IdentifyPanel,
  PasswordStrengthPanel,
} from "@/features/crypto/panels";
import { Badge } from "@/components/ui/badge";

const panels = [
  { value: "encode", label: "Encode / decode", icon: Binary, node: <EncodePanel /> },
  { value: "hash", label: "Hashing", icon: Fingerprint, node: <HashPanel /> },
  { value: "identify", label: "Hash identifier", icon: KeyRound, node: <IdentifyPanel /> },
  { value: "strength", label: "Passphrase strength", icon: Braces, node: <PasswordStrengthPanel /> },
  { value: "certificate", label: "Certificate", icon: FileBadge, node: <CertificatePanel /> },
];

export default function CryptographyPage() {
  const [params, setParams] = useSearchParams();
  const current = params.get("tab") ?? "encode";

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Cryptography"
        title="Cryptography workbench"
        description="Encoding, hashing, hash identification, passphrase assessment and X.509 inspection — all computed by the backend."
        actions={<Badge variant="secondary">No CyberChef binary required</Badge>}
      />

      <Tabs value={current} onValueChange={(value) => setParams({ tab: value }, { replace: true })}>
        <TabsList className="flex h-auto flex-wrap gap-1">
          {panels.map((panel) => (
            <TabsTrigger key={panel.value} value={panel.value} className="gap-1.5">
              <panel.icon className="size-3.5" />
              {panel.label}
            </TabsTrigger>
          ))}
        </TabsList>

        {panels.map((panel) => (
          <TabsContent key={panel.value} value={panel.value}>
            <Card>
              <CardContent className="pt-5">{panel.node}</CardContent>
            </Card>
          </TabsContent>
        ))}
      </Tabs>

      <div className="rounded-lg border border-border/60 bg-surface/40 px-4 py-3 text-[11px] leading-relaxed text-muted-foreground">
        Cryptographic results are returned directly to your browser and are not persisted. Formal cryptographic review
        and key management remain out of scope for this workbench.
      </div>
    </div>
  );
}
