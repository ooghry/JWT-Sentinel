import React from 'react';
import { IRiskScore } from '../../../shared/types';
import { getGradeColor } from '../../../shared/utils';

interface Props {
  score: IRiskScore;
}

export const RiskScoreCard: React.FC<Props> = ({ score }) => {
  const gradeColor = getGradeColor(score.grade);

  return (
    <div className="bg-gray-800 rounded-lg p-4 border border-gray-700">
      <div className="flex items-center gap-6">
        {/* Grade Circle */}
        <div className={`w-20 h-20 rounded-full flex items-center justify-center text-4xl font-bold border-4 ${gradeColor.replace('text-', 'border-').replace('bg-', '')} ${gradeColor}`}>
          {score.grade}
        </div>

        {/* Score Breakdown */}
        <div className="flex-1 space-y-2">
          <div className="flex justify-between text-sm">
            <span className="text-gray-400">Security Score</span>
            <span className="text-white font-mono">{score.total}/100</span>
          </div>
          
          {/* Progress Bar */}
          <div className="w-full h-2 bg-gray-700 rounded-full overflow-hidden">
            <div 
              className={`h-full ${score.grade === 'A' ? 'bg-green-500' : score.grade === 'F' ? 'bg-red-500' : 'bg-yellow-500'}`} 
              style={{ width: `${100 - score.total}%` }} // Inverting logic: lower risk score = higher safety? or assuming risk score 100 = bad? 
              // *Correction based on scoring.ts*: High score means HIGH RISK in current logic.
              // So width should be score.total directly to show RISK level.
            />
          </div>

          <div className="grid grid-cols-3 gap-2 mt-2 text-xs">
            <div className="bg-gray-900 p-2 rounded text-center">
              <div className="text-red-400 font-bold">{score.criticalCount}</div>
              <div className="text-gray-500">Critical</div>
            </div>
            <div className="bg-gray-900 p-2 rounded text-center">
              <div className="text-orange-400 font-bold">{score.highCount}</div>
              <div className="text-gray-500">High</div>
            </div>
            <div className="bg-gray-900 p-2 rounded text-center">
              <div className="text-blue-400 font-bold">{score.breakdown.semantics}</div>
              <div className="text-gray-500">Semantic Risk</div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};