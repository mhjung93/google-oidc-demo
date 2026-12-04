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

contract TraceVerifier {
    // Scalar field size
    uint256 constant r    = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    // Base field size
    uint256 constant q   = 21888242871839275222246405745257275088696311157297823662689037894645226208583;

    // Verification Key data
    uint256 constant alphax  = 321267386186892361787893782439982736488276932020344871952240340341690294362;
    uint256 constant alphay  = 3645973699894535979859721866722947026547402862069842172567138159163072620303;
    uint256 constant betax1  = 16858568151901782659163799644368872129620357527545472932698298418682438619112;
    uint256 constant betax2  = 16109439579741414744105248650251506385961388743435318677868822236790139468452;
    uint256 constant betay1  = 10134953891981349726256741849925027871670832843455532672396139050944218820473;
    uint256 constant betay2  = 14284207636196136385700009510410452607787550747631201560743619098845397879802;
    uint256 constant gammax1 = 11559732032986387107991004021392285783925812861821192530917403151452391805634;
    uint256 constant gammax2 = 10857046999023057135944570762232829481370756359578518086990519993285655852781;
    uint256 constant gammay1 = 4082367875863433681332203403145435568316851327593401208105741076214120093531;
    uint256 constant gammay2 = 8495653923123431417604973247489272438418190587263600148770280649306958101930;
    uint256 constant deltax1 = 16746479824280338087490573742822607556813250506363380498095473771136397727061;
    uint256 constant deltax2 = 3797335652375986403358503931218078575692049576543175443337756710508667848995;
    uint256 constant deltay1 = 12462177691087755158157450710541416419054280624224489866611844024389941118657;
    uint256 constant deltay2 = 19125294459856154250917213559095195495185613951325035995733031153135218715526;

    
    uint256 constant IC0x = 20500470193643670059790121683621163641093387175377375161327124162823182819129;
    uint256 constant IC0y = 20174127816531076042960268460098153648132410338787711655548833734517470975548;
    
    uint256 constant IC1x = 19270773662664569919931128750541409862606801454070482209336496057438783929610;
    uint256 constant IC1y = 10659698919163098300365430214507377715665102737149876079732309877234796799129;
    
    uint256 constant IC2x = 7247586537159462242045164297958168072667889055370874855625689581542521304952;
    uint256 constant IC2y = 2044463997007211547128015289004900942489594798421910479396338774546492001591;
    
    uint256 constant IC3x = 278074195706229827089079525108653623546460140899237631900010858985622928270;
    uint256 constant IC3y = 18649959987706788058207516745397065683260815206133580737090464357996749993950;
    
    uint256 constant IC4x = 11845635250327360107554516726915884628140272235465072531562646535298404191283;
    uint256 constant IC4y = 5187898746831893341548995958792364669203158806847252176379484718948534704790;
    
    uint256 constant IC5x = 16799609784115501261100682544376557826617581419391232609827004334572290281371;
    uint256 constant IC5y = 2487423102273026625031695763865905388011066381902482229315396872568986644510;
    
    uint256 constant IC6x = 6963719455390480438413986830280840380212320733045011331720072801795189301179;
    uint256 constant IC6y = 9971053502080734328237946710061949923657999475024660862721996828472681056386;
    
    uint256 constant IC7x = 6889426027578177264069589230303703933843036377978195144820879062541264289146;
    uint256 constant IC7y = 19623082262725142754343583915766765033176496289534954778864318207624785996128;
    
    uint256 constant IC8x = 18786408567532757429944392241606194863995807699486129569294744860057440316667;
    uint256 constant IC8y = 2422303371641247919353111575561829870505462640645719665712830496433611901165;
    
    uint256 constant IC9x = 14493734940631077782498360955790041436997496335049954414377148350911052473998;
    uint256 constant IC9y = 18880903144228976907898299878050194996522326700681365990731961127497575037859;
    
 
    // Memory data
    uint16 constant pVk = 0;
    uint16 constant pPairing = 128;

    uint16 constant pLastMem = 896;

    function verifyProof(uint[2] calldata _pA, uint[2][2] calldata _pB, uint[2] calldata _pC, uint[9] calldata _pubSignals) public view returns (bool) {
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
            

            // Validate all evaluations
            let isValid := checkPairing(_pA, _pB, _pC, _pubSignals, pMem)

            mstore(0, isValid)
             return(0, 0x20)
         }
     }
 }
