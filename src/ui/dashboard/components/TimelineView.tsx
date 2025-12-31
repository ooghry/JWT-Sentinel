import React from 'react';
import { ITokenTimeline } from '../../../shared/types';
import { formatDate, formatDuration } from '../../../shared/utils';

interface Props {
  timeline: ITokenTimeline;
}

export const TimelineView: React.FC<Props> = ({ timeline }) => {
  const { lifespanAnalysis } = timeline;

  return (
    <div className="space-y-4">
      {/* Lifecycle Stats */}
      <div className="grid grid-cols-2 gap-4">
        <div className="bg-gray-900 p-3 rounded border border-gray-700">
          <div className="text-xs text-gray-500">First Seen</div>
          <div className="text-sm text-white">{formatDate(timeline.firstSeen)}</div>
        </div>
        <div className="bg-gray-900 p-3 rounded border border-gray-700">
          <div className="text-xs text-gray-500">Last Seen</div>
          <div className="text-sm text-white">{formatDate(timeline.lastSeen)}</div>
        </div>
        <div className="bg-gray-900 p-3 rounded border border-gray-700">
          <div className="text-xs text-gray-500">Total Usage</div>
          <div className="text-sm text-white">{timeline.usageCount} times</div>
        </div>
        <div className="bg-gray-900 p-3 rounded border border-gray-700">
          <div className="text-xs text-gray-500">Lifespan Category</div>
          <div className={`text-sm font-bold uppercase ${
            lifespanAnalysis.lifespanCategory === 'excessive' ? 'text-red-400' :
            lifespanAnalysis.lifespanCategory === 'short' ? 'text-green-400' : 'text-yellow-400'
          }`}>
            {lifespanAnalysis.lifespanCategory}
          </div>
        </div>
      </div>

      {/* Expiry Bar */}
      {lifespanAnalysis.totalLifespan && (
        <div className="mt-4">
          <div className="flex justify-between text-xs text-gray-400 mb-1">
            <span>Issued</span>
            <span>Expires</span>
          </div>
          <div className="w-full h-2 bg-gray-700 rounded-full relative">
            <div 
              className={`absolute top-0 left-0 h-full rounded-full ${lifespanAnalysis.isExpired ? 'bg-red-500' : 'bg-green-500'}`}
              style={{ width: `${Math.min(100, (lifespanAnalysis.totalLifespan - (lifespanAnalysis.remainingLife || 0)) / lifespanAnalysis.totalLifespan * 100)}%` }}
            />
          </div>
          <div className="flex justify-between text-xs mt-1">
            <span className="text-gray-500">{formatDate((lifespanAnalysis.issuedAt || 0) * 1000)}</span>
            <span className={lifespanAnalysis.isExpired ? 'text-red-400' : 'text-green-400'}>
              {lifespanAnalysis.isExpired ? 'EXPIRED' : `${formatDuration(lifespanAnalysis.remainingLife || 0)} left`}
            </span>
          </div>
        </div>
      )}

      {/* Sources */}
      <div className="mt-4">
         <span className="text-xs text-gray-500 block mb-2">Detected In Sources:</span>
         <div className="flex flex-wrap gap-2">
            {timeline.seenInSources.map(s => (
              <span key={s} className="px-2 py-1 bg-gray-700 rounded text-xs text-gray-300 border border-gray-600">
                {s}
              </span>
            ))}
         </div>
      </div>
    </div>
  );
};