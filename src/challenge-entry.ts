// The page's second script. main.ts redraws all of #app on every action and its tests load it
// alone, so the Challenge stands outside #app and starts from here.
import { mountThresholdDecryptChallenge } from './student-challenge';

mountThresholdDecryptChallenge(document.getElementById('challenge')!);
