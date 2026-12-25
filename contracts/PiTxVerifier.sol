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

contract PiTxVerifier {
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
    uint256 constant deltax1 = 9579811867883587223840157339221024348068636064834777671480900216832156089952;
    uint256 constant deltax2 = 6428145100978117872403812913066548824528861917063752339229153563746672341101;
    uint256 constant deltay1 = 6298953037265151795550710246791581200448537670889035846172203329916313778547;
    uint256 constant deltay2 = 359739333657311880092619352100023655518536377790803121869031864811259043459;

    
    uint256 constant IC0x = 18493147656314611161800343253284161830770805137075222045264905327371217847871;
    uint256 constant IC0y = 16990461900381669376321798243262911759048593413717614685463871712873343815759;
    
    uint256 constant IC1x = 15281775063517390257058247279931314341358914038546359495212143209281658820583;
    uint256 constant IC1y = 20085133850273637648166179489665702084488787972673408360274919099513421220489;
    
    uint256 constant IC2x = 18757161955317530387120376135164820671645067239896798561827028804454416187153;
    uint256 constant IC2y = 9216997720835486074848765933791320762522070045979829791802124352337997903821;
    
    uint256 constant IC3x = 4134004627676486072199089716518761485099822564098852955562052785331312667346;
    uint256 constant IC3y = 11126338734772235327902558266841663475440327304337253433969297349388940032265;
    
    uint256 constant IC4x = 5572434182135102145251460562707289158722775459851112487909969103339280921574;
    uint256 constant IC4y = 13562333217969923228331580729734961361648170507793300466982766109480817721492;
    
    uint256 constant IC5x = 1327159071808204487890017603181497993898290196967933621935611023420133076127;
    uint256 constant IC5y = 21233482831031607356542272117925126873701455980135143861984027064780992628937;
    
    uint256 constant IC6x = 7254470400550490858682935457464570873690181749508540983581366666844740959200;
    uint256 constant IC6y = 4958967525102875745185792937697568232126370596519009387905255382512337525351;
    
    uint256 constant IC7x = 13235352492902651659672449277143023831280529550968983711885969612204540445785;
    uint256 constant IC7y = 16923728703803425845838018897669768054592434650844799959279450425504496657559;
    
    uint256 constant IC8x = 3282823674511774303494284174081332931549876154628205711068433051538260874035;
    uint256 constant IC8y = 16687253544476716674139338604269070017207671821417572085646143138893990853814;
    
    uint256 constant IC9x = 14633776034604018385080925565073397799350806886734106805846715876334354625973;
    uint256 constant IC9y = 1176838722531224709574413063221906540329332374439110595106304619066382426397;
    
 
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
