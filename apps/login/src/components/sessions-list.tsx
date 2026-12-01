"use client";

import type { SessionProvider } from "@/lib/session-provider";
import { timestampDate } from "@zitadel/client";
import { Session } from "@zitadel/proto/zitadel/session/v2/session_pb";
import { useState } from "react";
import { Alert } from "./alert";
import { SessionItem } from "./session-item";
import { Translated } from "./translated";

type Props = {
  sessions: { session: Session; provider?: SessionProvider }[];
  requestId?: string;
};

export function SessionsList({ sessions, requestId }: Props) {
  const [list, setList] = useState<Props["sessions"]>(sessions);
  return sessions ? (
    <div className="flex flex-col space-y-2">
      {list
        .filter(({ session }) => session.factors?.user?.loginName)
        // sort by change date descending
        .sort(({ session: a }, { session: b }) => {
          const dateA = a.changeDate ? timestampDate(a.changeDate).getTime() : 0;
          const dateB = b.changeDate ? timestampDate(b.changeDate).getTime() : 0;
          return dateB - dateA;
        })
        // TODO: add sorting to move invalid sessions to the bottom
        .map(({ session, provider }) => {
          return (
            <SessionItem
              session={session}
              provider={provider}
              requestId={requestId}
              reload={() => {
                setList((rows) => rows.filter((row) => row.session.id !== session.id));
              }}
              key={session.id}
            />
          );
        })}
    </div>
  ) : (
    <Alert>
      <Translated i18nKey="noResults" namespace="accounts" />
    </Alert>
  );
}
