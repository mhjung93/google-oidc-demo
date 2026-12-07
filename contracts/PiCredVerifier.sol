// SPDX-License-Identifier: GPL-3.0
/*
    Copyright 2021 0KIMS association.

    This file is generated with [snarkJS](https://github.com/iden3/snarkjs).

    snarkJS is a free software: you can redistribute it and/or modify it
    under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    snarkJS is distributed in the hope that it will be useful, but WITHOUT
    ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
    or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public
    License for more details.

    You should have received a copy of the GNU General Public License
    along with snarkJS. If not, see <https://www.gnu.org/licenses/>.
*/

pragma solidity >=0.7.0 <0.9.0;

contract PiCredVerifier {
    // Scalar field size
    uint256 constant r    = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    // Base field size
    uint256 constant q   = 21888242871839275222246405745257275088696311157297823662689037894645226208583;

    // Verification Key data
    uint256 constant alphax  = 20491192805390485299153009773594534940189261866228447918068658471970481763042;
    uint256 constant alphay  = 9383485363053290200918347156157836566562967994039712273449902621266178545958;
    uint256 constant betax1  = 4252822878758300859123897981450591353533073413197771768651442665752259397132;
    uint256 constant betax2  = 6375614351688725206403948262868962793625744043794305715222011528459656738731;
    uint256 constant betay1  = 21847035105528745403288232691147584728191162732299865338377159692350059136679;
    uint256 constant betay2  = 10505242626370262277552901082094356697409835680220590971873171140371331206856;
    uint256 constant gammax1 = 11559732032986387107991004021392285783925812861821192530917403151452391805634;
    uint256 constant gammax2 = 10857046999023057135944570762232829481370756359578518086990519993285655852781;
    uint256 constant gammay1 = 4082367875863433681332203403145435568316851327593401208105741076214120093531;
    uint256 constant gammay2 = 8495653923123431417604973247489272438418190587263600148770280649306958101930;
    uint256 constant deltax1 = 8913184877853916810890764635798721039804776168563931715374053511638153238239;
    uint256 constant deltax2 = 21772574639026410654213451027853771978745416297314711035964593891860920289270;
    uint256 constant deltay1 = 3612022950319508018462199381453761146072685022095891816817399051593112769586;
    uint256 constant deltay2 = 21672853671530648509609755823261536299173229767592504607686681638896861496955;

    
    uint256 constant IC0x = 1943144348533057504783982236621557764316842040547461471517038273826782103920;
    uint256 constant IC0y = 17154979518791972308098493258981294569799828723790909508496214557133159602288;
    
    uint256 constant IC1x = 14862656963948832272158865434247574134639638174842961909669553028085004342042;
    uint256 constant IC1y = 11411709541960546607080466863828833729318298428090114797816108437070105674917;
    
    uint256 constant IC2x = 20522165202748768817123345870267238168730049490945569583839540287843607484448;
    uint256 constant IC2y = 5663749272689598385565907481481103277716745888710630814157572207452929277633;
    
    uint256 constant IC3x = 1485164843328323594173738060280424453681624313126361747836614482672380171685;
    uint256 constant IC3y = 20124090070145238985566735477331808101676880095658414116380791816124528047692;
    
    uint256 constant IC4x = 11216140094716176475821683853397156444842523387592177923220705039140448916434;
    uint256 constant IC4y = 2075644801144579603764893799638215328073796278638052868756104270331631474956;
    
    uint256 constant IC5x = 7503995372878831588387211405523142791201951664337766290041511128217594495197;
    uint256 constant IC5y = 8719892884164543392382026126212058556774957576985800244019015876416642074955;
    
    uint256 constant IC6x = 13915376281339849983796588564641162364114795526526420684744945672053647293329;
    uint256 constant IC6y = 2211806681672613533424837681092758251446735555583445755332274878316978947243;
    
    uint256 constant IC7x = 16583159970634319071236256557404038214271964598924282901152027799386112365630;
    uint256 constant IC7y = 19288009009207421417899119150139512359988727779272154974010229755795069445032;
    
    uint256 constant IC8x = 15650159327125479460467086015130282256491104340425468792603412846487937140361;
    uint256 constant IC8y = 17899944737464594618321036460176274992770491897059110995208253385262065729055;
    
    uint256 constant IC9x = 1608477306996604218294603598916393423957352786303079239658536882353450383811;
    uint256 constant IC9y = 14328814170525033374707593971304300239344490547293227383557853514301342147597;
    
    uint256 constant IC10x = 4869634125070240241863254100494851757801528919071869249779217781531388549640;
    uint256 constant IC10y = 7609734747722636414715705860538316672074148066164287290389432483186313245692;
    
    uint256 constant IC11x = 12624248801083412218008091526130226373456099160031678203253900172578355282816;
    uint256 constant IC11y = 19977387538840340301543294041973678559228018581554380512737719633549184875809;
    
    uint256 constant IC12x = 13951248122393315374319778386828515229558287659425128121364397447955594670785;
    uint256 constant IC12y = 21475762891630734024115960884542662319228434381490357431052440928184303251630;
    
    uint256 constant IC13x = 773606987170611884652865799996494644087428124696326016813856023445819320325;
    uint256 constant IC13y = 17129760728109234601192185926733104048759570890787027895323814837870630315863;
    
    uint256 constant IC14x = 9050719178711483779662053984266555454445135466783787455907275435091604186938;
    uint256 constant IC14y = 17083268512540534578856666779113431390660352928041845860316770338879547129462;
    
    uint256 constant IC15x = 16486794430581687540935533846100844874670495339279088797420994304031952062281;
    uint256 constant IC15y = 15267729343557827754199723153157942024567364095623589153596630771081092588011;
    
    uint256 constant IC16x = 4648176859903537231664011841820104180098189259206790368605364094498174814100;
    uint256 constant IC16y = 21373564660257327459212104820458528523049060356902595216483309181531120129244;
    
    uint256 constant IC17x = 11762506526020733010559582058411394475633192502982384940344473016858740052482;
    uint256 constant IC17y = 5836519669826323769909005006303070114129366084682404890342745130772656128870;
    
    uint256 constant IC18x = 8646766874233789650472895388770452229269324753993624893685749085439608638137;
    uint256 constant IC18y = 16982940981533028763821371053408994192132628671411732712680989142608266238799;
    
    uint256 constant IC19x = 16931051418215771794917136673861640031579047269292336891520678065598515796359;
    uint256 constant IC19y = 1614366274894843229862041122444064471638419770465860089989865875362756314701;
    
    uint256 constant IC20x = 13501007492650354494021313789459859151965598089458972645362919300635215251388;
    uint256 constant IC20y = 9356148670816219985950578313224972784624227488351448300617072014837016078050;
    
    uint256 constant IC21x = 16855676379705561005745420184610732541212777526391227449746359875963496409417;
    uint256 constant IC21y = 5319326742084025491185596762320167612765843268814197536026302751332033406199;
    
    uint256 constant IC22x = 14022630272620328303186712452761595737543680921170740394602858966392405783079;
    uint256 constant IC22y = 13557905835204111614506828098945000222288121789739391725692649442384671833452;
    
    uint256 constant IC23x = 1403461996032898368827013513319615909434805361422159631362577465686824791362;
    uint256 constant IC23y = 14751119720102338841800630644696289354066709910301042299196377301462284089542;
    
    uint256 constant IC24x = 19721716676254726893018828619888430762174399255992825219125654989126595878648;
    uint256 constant IC24y = 5650289668272772510566532598060921705267284155073508007430020083200997356935;
    
    uint256 constant IC25x = 5821848814597278227823720059089169145318915504007990793066914822348099927589;
    uint256 constant IC25y = 20092526053777687403692210107371396389483621964037466028192434341217042370802;
    
    uint256 constant IC26x = 20772597899955943574648009728517186771615553241520298181327602310338468416062;
    uint256 constant IC26y = 11421201368055343595344352533892373633230102845471022076022407473573690341768;
    
    uint256 constant IC27x = 2580077774764214283679310253045671447652519529753080402789496760061601712462;
    uint256 constant IC27y = 4720539662934435616141615609669892422814680016707887690751439304370802619068;
    
 
    // Memory data
    uint16 constant pVk = 0;
    uint16 constant pPairing = 128;

    uint16 constant pLastMem = 896;

    function verifyProof(uint[2] calldata _pA, uint[2][2] calldata _pB, uint[2] calldata _pC, uint[27] calldata _pubSignals) public view returns (bool) {
        assembly {
            function checkField(v) {
                if iszero(lt(v, r)) {
                    mstore(0, 0)
                    return(0, 0x20)
                }
            }
            
            // G1 function to multiply a G1 value(x,y) to value in an address
            function g1_mulAccC(pR, x, y, s) {
                let success
                let mIn := mload(0x40)
                mstore(mIn, x)
                mstore(add(mIn, 32), y)
                mstore(add(mIn, 64), s)

                success := staticcall(sub(gas(), 2000), 7, mIn, 96, mIn, 64)

                if iszero(success) {
                    mstore(0, 0)
                    return(0, 0x20)
                }

                mstore(add(mIn, 64), mload(pR))
                mstore(add(mIn, 96), mload(add(pR, 32)))

                success := staticcall(sub(gas(), 2000), 6, mIn, 128, pR, 64)

                if iszero(success) {
                    mstore(0, 0)
                    return(0, 0x20)
                }
            }

            function checkPairing(pA, pB, pC, pubSignals, pMem) -> isOk {
                let _pPairing := add(pMem, pPairing)
                let _pVk := add(pMem, pVk)

                mstore(_pVk, IC0x)
                mstore(add(_pVk, 32), IC0y)

                // Compute the linear combination vk_x
                
                g1_mulAccC(_pVk, IC1x, IC1y, calldataload(add(pubSignals, 0)))
                
                g1_mulAccC(_pVk, IC2x, IC2y, calldataload(add(pubSignals, 32)))
                
                g1_mulAccC(_pVk, IC3x, IC3y, calldataload(add(pubSignals, 64)))
                
                g1_mulAccC(_pVk, IC4x, IC4y, calldataload(add(pubSignals, 96)))
                
                g1_mulAccC(_pVk, IC5x, IC5y, calldataload(add(pubSignals, 128)))
                
                g1_mulAccC(_pVk, IC6x, IC6y, calldataload(add(pubSignals, 160)))
                
                g1_mulAccC(_pVk, IC7x, IC7y, calldataload(add(pubSignals, 192)))
                
                g1_mulAccC(_pVk, IC8x, IC8y, calldataload(add(pubSignals, 224)))
                
                g1_mulAccC(_pVk, IC9x, IC9y, calldataload(add(pubSignals, 256)))
                
                g1_mulAccC(_pVk, IC10x, IC10y, calldataload(add(pubSignals, 288)))
                
                g1_mulAccC(_pVk, IC11x, IC11y, calldataload(add(pubSignals, 320)))
                
                g1_mulAccC(_pVk, IC12x, IC12y, calldataload(add(pubSignals, 352)))
                
                g1_mulAccC(_pVk, IC13x, IC13y, calldataload(add(pubSignals, 384)))
                
                g1_mulAccC(_pVk, IC14x, IC14y, calldataload(add(pubSignals, 416)))
                
                g1_mulAccC(_pVk, IC15x, IC15y, calldataload(add(pubSignals, 448)))
                
                g1_mulAccC(_pVk, IC16x, IC16y, calldataload(add(pubSignals, 480)))
                
                g1_mulAccC(_pVk, IC17x, IC17y, calldataload(add(pubSignals, 512)))
                
                g1_mulAccC(_pVk, IC18x, IC18y, calldataload(add(pubSignals, 544)))
                
                g1_mulAccC(_pVk, IC19x, IC19y, calldataload(add(pubSignals, 576)))
                
                g1_mulAccC(_pVk, IC20x, IC20y, calldataload(add(pubSignals, 608)))
                
                g1_mulAccC(_pVk, IC21x, IC21y, calldataload(add(pubSignals, 640)))
                
                g1_mulAccC(_pVk, IC22x, IC22y, calldataload(add(pubSignals, 672)))
                
                g1_mulAccC(_pVk, IC23x, IC23y, calldataload(add(pubSignals, 704)))
                
                g1_mulAccC(_pVk, IC24x, IC24y, calldataload(add(pubSignals, 736)))
                
                g1_mulAccC(_pVk, IC25x, IC25y, calldataload(add(pubSignals, 768)))
                
                g1_mulAccC(_pVk, IC26x, IC26y, calldataload(add(pubSignals, 800)))
                
                g1_mulAccC(_pVk, IC27x, IC27y, calldataload(add(pubSignals, 832)))
                

                // -A
                mstore(_pPairing, calldataload(pA))
                mstore(add(_pPairing, 32), mod(sub(q, calldataload(add(pA, 32))), q))

                // B
                mstore(add(_pPairing, 64), calldataload(pB))
                mstore(add(_pPairing, 96), calldataload(add(pB, 32)))
                mstore(add(_pPairing, 128), calldataload(add(pB, 64)))
                mstore(add(_pPairing, 160), calldataload(add(pB, 96)))

                // alpha1
                mstore(add(_pPairing, 192), alphax)
                mstore(add(_pPairing, 224), alphay)

                // beta2
                mstore(add(_pPairing, 256), betax1)
                mstore(add(_pPairing, 288), betax2)
                mstore(add(_pPairing, 320), betay1)
                mstore(add(_pPairing, 352), betay2)

                // vk_x
                mstore(add(_pPairing, 384), mload(add(pMem, pVk)))
                mstore(add(_pPairing, 416), mload(add(pMem, add(pVk, 32))))


                // gamma2
                mstore(add(_pPairing, 448), gammax1)
                mstore(add(_pPairing, 480), gammax2)
                mstore(add(_pPairing, 512), gammay1)
                mstore(add(_pPairing, 544), gammay2)

                // C
                mstore(add(_pPairing, 576), calldataload(pC))
                mstore(add(_pPairing, 608), calldataload(add(pC, 32)))

                // delta2
                mstore(add(_pPairing, 640), deltax1)
                mstore(add(_pPairing, 672), deltax2)
                mstore(add(_pPairing, 704), deltay1)
                mstore(add(_pPairing, 736), deltay2)


                let success := staticcall(sub(gas(), 2000), 8, _pPairing, 768, _pPairing, 0x20)

                isOk := and(success, mload(_pPairing))
            }

            let pMem := mload(0x40)
            mstore(0x40, add(pMem, pLastMem))

            // Validate that all evaluations ∈ F
            
            checkField(calldataload(add(_pubSignals, 0)))
            
            checkField(calldataload(add(_pubSignals, 32)))
            
            checkField(calldataload(add(_pubSignals, 64)))
            
            checkField(calldataload(add(_pubSignals, 96)))
            
            checkField(calldataload(add(_pubSignals, 128)))
            
            checkField(calldataload(add(_pubSignals, 160)))
            
            checkField(calldataload(add(_pubSignals, 192)))
            
            checkField(calldataload(add(_pubSignals, 224)))
            
            checkField(calldataload(add(_pubSignals, 256)))
            
            checkField(calldataload(add(_pubSignals, 288)))
            
            checkField(calldataload(add(_pubSignals, 320)))
            
            checkField(calldataload(add(_pubSignals, 352)))
            
            checkField(calldataload(add(_pubSignals, 384)))
            
            checkField(calldataload(add(_pubSignals, 416)))
            
            checkField(calldataload(add(_pubSignals, 448)))
            
            checkField(calldataload(add(_pubSignals, 480)))
            
            checkField(calldataload(add(_pubSignals, 512)))
            
            checkField(calldataload(add(_pubSignals, 544)))
            
            checkField(calldataload(add(_pubSignals, 576)))
            
            checkField(calldataload(add(_pubSignals, 608)))
            
            checkField(calldataload(add(_pubSignals, 640)))
            
            checkField(calldataload(add(_pubSignals, 672)))
            
            checkField(calldataload(add(_pubSignals, 704)))
            
            checkField(calldataload(add(_pubSignals, 736)))
            
            checkField(calldataload(add(_pubSignals, 768)))
            
            checkField(calldataload(add(_pubSignals, 800)))
            
            checkField(calldataload(add(_pubSignals, 832)))
            

            // Validate all evaluations
            let isValid := checkPairing(_pA, _pB, _pC, _pubSignals, pMem)

            mstore(0, isValid)
             return(0, 0x20)
         }
     }
 }
