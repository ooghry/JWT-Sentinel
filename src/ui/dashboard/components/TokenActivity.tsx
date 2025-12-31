import { formatDate } from '../../../shared/utils';
import { ITokenTimeline } from '../../../shared/types';

export const TokenActivity = ({ timeline }: { timeline: ITokenTimeline }) => {
  if (!timeline.urlHistory?.length) {
    return <div className="text-gray-500">No URL activity recorded.</div>;
  }

  return (
    <div className="space-y-2">
      {timeline.urlHistory
        .slice()
        .sort((a, b) => b.timestamp - a.timestamp)
        .map((e, i) => (
          <div
            key={i}
            className="bg-gray-800 border border-gray-700 rounded p-3 text-sm"
          >
            <div className="flex justify-between">
              <span className="text-blue-400 truncate">{e.url}</span>
              <span className="text-xs text-gray-500">
                {formatDate(e.timestamp)}
              </span>
            </div>
            <div className="text-xs text-gray-500 mt-1">
              Source: {e.source}
            </div>
          </div>
        ))}
    </div>
  );
};
